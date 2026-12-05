/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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

#if !defined (LWS_PLUGIN_STATIC)
#if !defined(LWS_DLL)
#define LWS_DLL
#endif
#if !defined(LWS_INTERNAL)
#define LWS_INTERNAL
#endif
#include <libwebsockets.h>
#endif

#include <string.h>
#include <fcntl.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>
#include <libwebsockets/lws-dht-dnssec.h>
#include <errno.h>

#define LWS_AUTH_DNS_MAX_ZONE_SIZE (1024 * 1024)

/* absolute length caps on the two suspended-query queues */
#define LWS_AUTH_DNS_MAX_PENDING_QUERIES	1024

/*
 * G-508: a query for a zone we don't hold starts a zone fetch from the DHT,
 * and queries come over UDP from any (spoofable) source: new fetches are
 * rate-limited by token buckets, a burst of so many, refilled at one per
 * an interval.  A query for a zone already being fetched waits on that fetch.
 *
 * G-535: each source host (lws_sa46_host_key(): an IPv4 address, or an IPv6
 * /64) has its own small bucket, so one source, or one forged address,
 * can't take every fetch there is; the bucket of the vhost as a whole is a
 * larger cap over them all, bounding the DHT traffic queries can cause.  The
 * hosts tracked are bounded, the least recently seen recycled.
 *
 * G-571: but a UDP source is only what it claims, so a forger spread over
 * enough addresses can still keep the vhost's bucket empty.  So the last
 * LWS_AUTH_DNS_DHT_FETCH_TCP_RESERVE tokens of it are for TCP queries only,
 * whose source is proven, and a UDP query that finds only those left is
 * answered TC=1, so a real resolver asks again over TCP and gets one.  TCP
 * sources have their own host buckets (and LRU), so forging a resolver's
 * address over UDP doesn't spend what its TCP queries get either.
 *
 * The reserve is a quarter of the burst: two TCP sources' whole host burst
 * at once, leaving UDP three quarters of it.  Since UDP may only take a
 * token above the reserve, a token TCP took is refilled before UDP gets any.
 *
 * G-689: the caps on what may be waiting for fetches, dht-max-pending
 * domains and LWS_AUTH_DNS_MAX_PENDING_QUERIES queries, are reserved the same
 * way: UDP queries may only fill three quarters of each, the last quarter is
 * for TCP queries.  And a domain waits at most LWS_AUTH_DNS_DHT_WAIT_US after
 * the query that started its fetch, however many queries join it, so queries
 * that cost no token can't keep a domain pending.  So under a forged flood
 * TCP queries still start fetches at the refill rate, each source host at
 * its own.
 */
#define LWS_AUTH_DNS_DHT_FETCH_BURST		32
#define LWS_AUTH_DNS_DHT_FETCH_REFILL_US	(250 * LWS_US_PER_MS)
#define LWS_AUTH_DNS_DHT_FETCH_TCP_RESERVE	(LWS_AUTH_DNS_DHT_FETCH_BURST / 4)
#define LWS_AUTH_DNS_DHT_FETCH_HOST_BURST	4
#define LWS_AUTH_DNS_DHT_FETCH_HOST_REFILL_US	(2 * LWS_US_PER_SEC)
#define LWS_AUTH_DNS_DHT_FETCH_HOSTS		256
/* the share of a cap on waiting queries only TCP queries may use */
#define LWS_AUTH_DNS_TCP_RESERVE(_cap)		((_cap) / 4)
/* how long a domain's queries wait for its fetch, from the first */
#define LWS_AUTH_DNS_DHT_WAIT_US		(5 * LWS_US_PER_SEC)
#define LWS_AUTH_DNS_MAX_PENDING_DNSBL		256

/*
 * RFC 5155 7.2: a denial of existence never needs more than the NSEC3 RRs
 * matching the closest encloser and covering the next closer name and the
 * wildcard at the closest encloser
 */
#define LWS_AUTH_DNS_MAX_NSEC3_PROOF		3

/*
 * G-289: the most a UDP answer may be, whatever EDNS0 payload size the
 * querier advertises.  1232 keeps the datagram inside the IPv6 minimum MTU,
 * so it is never fragmented (DNS Flag Day 2020, RFC 9715): fragments are
 * what makes off-path spoofing of answers possible, and the cap also bounds
 * what a spoofed query can reflect.  Without EDNS0 the limit is RFC 1035's
 * 512, and an advertised size below 512 means 512 (RFC 6891 6.2.5).  Our
 * own OPT advertises the same 1232.
 */
#define LWS_AUTH_DNS_UDP_MAX			1232
#define LWS_AUTH_DNS_UDP_MIN			512
#define LWS_AUTH_DNS_OPT_LEN			11

/*
 * G-289: UDP response rate limiting defaults, see the "rrl-*" pvos in
 * protocol_lws_auth_dns.md
 */
#define LWS_AUTH_DNS_RRL_DEF_RATE		50
#define LWS_AUTH_DNS_RRL_DEF_SLIP		2
#define LWS_AUTH_DNS_RRL_DEF_V4_PREFIX		24
#define LWS_AUTH_DNS_RRL_DEF_V6_PREFIX		56
#define LWS_AUTH_DNS_RRL_DEF_TABLE		4096
#define LWS_AUTH_DNS_RRL_MAX_RATE		100000
#define LWS_AUTH_DNS_RRL_MAX_TABLE		(1024 * 1024)
#define LWS_AUTH_DNS_RRL_LOG_US			(60 * LWS_US_PER_SEC)
/* family byte, then up to a /128 */
#define LWS_AUTH_DNS_RRL_KEY_LEN		17

/*
 * The NSEC3 owner hash is recomputed per query, so the zone's iteration
 * count is a CPU cost an (untrusted, eg DHT-published) zone gets to choose:
 * LWS_AUTH_DNS_MAX_NSEC3_ITERATIONS from lws-auth-dns.h bounds it.
 */

/*
 * G-288: an api-test building this file in can count owner name compares by
 * defining this before it does, to check lookups stay bounded
 */
#if !defined(AUTH_DNS_TEST_OP)
#define AUTH_DNS_TEST_OP()
#endif

struct auth_dns_owner {
	struct auth_dns_rrset	*rs;
	size_t			nl;	/* owner name length, less a final dot */
	unsigned int		ord;	/* where the RRset is in the zone */
};

/* the RRsets of a zone sorted by owner name, ignoring case */

struct auth_dns_zone_index {
	struct auth_dns_owner	*o;
	size_t			count;
};

#if !defined(O_NOFOLLOW)
#define O_NOFOLLOW 0
#endif
#if !defined(O_DIRECTORY)
#define O_DIRECTORY 0
#endif

#if defined(LWS_WITH_AUTHORITATIVE_DNS)

static int
name_to_wire(const char *name, const char *origin, uint8_t *wire, size_t *wire_len)
{
	char f[256];
	const char *p;
	size_t wl = 0, l;

	if (!strcmp(name, "@") && origin[0]) {
		lws_strncpy(f, origin, sizeof(f));
	} else if (name[0] && name[strlen(name) - 1] != '.' && origin && origin[0]) {
		/* cut down by the snprintf, it would be another name */
		if (strlen(name) + 1 + strlen(origin) >= sizeof(f))
			return 1;
		lws_snprintf(f, sizeof(f), "%s.%s", name, origin);
	} else {
		lws_strncpy(f, name, sizeof(f));
	}

	/* the root on its own */
	if (!strcmp(f, "."))
		f[0] = '\0';

	int cycles = 0;
	p = f;
	while (*p) {
		if (++cycles > 128)
			return 1;
		const char *dot = strchr(p, '.');
		if (!dot)
			l = strlen(p);
		else
			l = lws_ptr_diff_size_t(dot, p);

		/*
		 * Only the root label is empty: one anywhere else (a leading
		 * dot, or "a..b") would end the name there on the wire, and
		 * the rest be read as whatever follows it
		 */
		if (!l || l > 63 || wl + 1 + l >= *wire_len)
			return 1;

		wire[wl++] = (uint8_t)l;
		memcpy(&wire[wl], p, l);
		for (size_t n = 0; n < l; n++)
			wire[wl + n] = (uint8_t)tolower(wire[wl + n]);
		wl += l;

		if (!dot)
			break;
		p = dot + 1;
	}

	/* terminating root label, and no more than 255 in all */
	if (wl >= *wire_len || wl + 1 > 255)
		return 1;
	wire[wl++] = 0;

	*wire_len = wl;
	return 0;
}

/*
 * Serialize one RR (owner name, type, class, ttl, rdlen, rdata) into the
 * response at *rp, returning nonzero without writing anything if it does not
 * fit inside max_buf.
 *
 * The owner name is encoded into a scratch buffer first because
 * name_to_wire() may re-qualify a relative owner name with the zone origin,
 * so its encoded length cannot be predicted from strlen(rs->name) and the
 * room has to be checked against what was actually produced.  The zone
 * parser now stores every owner name fully qualified, but this stays the
 * belt-and-braces check on the actual encoded length.
 */

static int
auth_dns_emit_rr(uint8_t **rp, uint8_t *dbuf, size_t max_buf,
		 struct auth_dns_rrset *rs, struct auth_dns_rr *rr,
		 const char *origin)
{
	uint8_t wire[256], *p = *rp;
	size_t wl = sizeof(wire);

	if (name_to_wire(rs->name, origin, wire, &wl))
		return 1;

	if (lws_ptr_diff_size_t(p, dbuf) + wl + 10 + rr->wire_rdata_len >
								      max_buf)
		return 1;

	memcpy(p, wire, wl);
	p += wl;

	*p++ = (uint8_t)(rs->type >> 8);	*p++ = (uint8_t)(rs->type);
	*p++ = (uint8_t)(rs->class_ >> 8);	*p++ = (uint8_t)(rs->class_);
	*p++ = (uint8_t)(rs->ttl >> 24);	*p++ = (uint8_t)(rs->ttl >> 16);
	*p++ = (uint8_t)(rs->ttl >> 8);		*p++ = (uint8_t)(rs->ttl);
	*p++ = (uint8_t)(rr->wire_rdata_len >> 8);
	*p++ = (uint8_t)(rr->wire_rdata_len);

	memcpy(p, rr->wire_rdata, rr->wire_rdata_len);
	*rp = p + rr->wire_rdata_len;

	return 0;
}

/*
 * base32hex (RFC 4648 7, no padding) as used for NSEC3 owner names.  The
 * alphabet is ordered, so encoded hashes can be compared with strcmp() to
 * place a hash in the NSEC3 chain.
 */

static const char b32hextab[] = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

static void
auth_dns_b32hex(const uint8_t *in, size_t len, char *out, size_t out_len)
{
	unsigned int bitb = 0;
	size_t o = 0;
	int bits = 0;

	while (len--) {
		bitb = (bitb << 8) | *in++;
		bits += 8;

		while (bits >= 5 && o + 2 <= out_len) {
			out[o++] = b32hextab[(bitb >> (bits - 5)) & 31];
			bits -= 5;
		}
	}

	if (bits && o + 2 <= out_len)
		out[o++] = b32hextab[(bitb << (5 - bits)) & 31];

	out[o] = '\0';
}

struct auth_dns_nsec3_params {
	uint8_t		salt[255];
	size_t		salt_len;
	uint16_t	iterations;
	uint8_t		alg;
};

/*
 * NSEC3PARAM and NSEC3 RDATA both start with
 * alg(1) flags(1) iterations(2) salt-len(1) salt(salt-len), so either kind
 * of record can tell us the zone's hash parameters.  Returns 0 if usable
 * parameters were found.
 */

static int
auth_dns_nsec3_params(struct auth_dns_zone *z,
		      struct auth_dns_nsec3_params *pa)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&z->rrset_list)) {
		struct auth_dns_rrset *rs = lws_container_of(d,
						struct auth_dns_rrset, list);
		struct auth_dns_rr *rr;

		if ((rs->type != 50 && rs->type != 51) ||
		    lws_dll2_is_empty(&rs->rr_list))
			continue;

		rr = lws_container_of(lws_dll2_get_head(&rs->rr_list),
				      struct auth_dns_rr, list);

		if (rr->wire_rdata_len < 5)
			continue;

		pa->alg = rr->wire_rdata[0];
		pa->iterations = (uint16_t)((rr->wire_rdata[2] << 8) |
					     rr->wire_rdata[3]);
		pa->salt_len = rr->wire_rdata[4];

		if (pa->salt_len > sizeof(pa->salt) ||
		    5 + pa->salt_len > rr->wire_rdata_len)
			continue;

		if (pa->salt_len)
			memcpy(pa->salt, rr->wire_rdata + 5, pa->salt_len);

		/* SHA-1 is the only defined NSEC3 hash algorithm */

		return pa->alg != 1 ||
		       pa->iterations > LWS_AUTH_DNS_MAX_NSEC3_ITERATIONS;
	} lws_end_foreach_dll(d);

	return 1;
}

/*
 * Compute the base32hex NSEC3 owner hash of a name.  The name is used fully
 * qualified so name_to_wire() cannot append the origin to it a second time.
 */

static int
auth_dns_nsec3_hash(const char *name, const struct auth_dns_nsec3_params *pa,
		    char *b32, size_t b32_len)
{
	uint8_t wire[256], hash[LWS_AUTH_DNS_NSEC3_HASH_LEN];
	size_t wl = sizeof(wire), nl = strlen(name);
	char fq[260];

	lws_snprintf(fq, sizeof(fq), "%s%s", name,
		     nl && name[nl - 1] == '.' ? "" : ".");

	if (name_to_wire(fq, "", wire, &wl))
		return 1;

	/*
	 * auth_dns_nsec3_params() already refuses a zone whose NSEC3PARAM asks
	 * for more than this, but the bound belongs next to the work it limits
	 */
	if (pa->iterations > LWS_AUTH_DNS_MAX_NSEC3_ITERATIONS)
		return 1;

	if (lws_auth_dns_nsec3_hash(wire, wl, pa->salt, pa->salt_len,
				    (unsigned int)pa->iterations, hash))
		return 1;

	auth_dns_b32hex(hash, sizeof(hash), b32, b32_len);

	return 0;
}

/* the first label of an NSEC3 owner name, uppercased for comparison */

static void
auth_dns_nsec3_owner_hash(const char *name, char *b32, size_t b32_len)
{
	size_t n = 0;

	while (name[n] && name[n] != '.' && n + 1 < b32_len) {
		b32[n] = (char)toupper((unsigned char)name[n]);
		n++;
	}

	b32[n] = '\0';
}

/* the Next Hashed Owner Name field of an NSEC3 RDATA, base32hex encoded */

static int
auth_dns_nsec3_next_hash(const struct auth_dns_rr *rr, char *b32,
			 size_t b32_len)
{
	size_t sl, hl;

	if (rr->wire_rdata_len < 6)
		return 1;

	sl = rr->wire_rdata[4];
	if (6 + sl > rr->wire_rdata_len)
		return 1;

	hl = rr->wire_rdata[5 + sl];
	if (6 + sl + hl > rr->wire_rdata_len)
		return 1;

	auth_dns_b32hex(rr->wire_rdata + 6 + sl, hl, b32, b32_len);

	return 0;
}

/*
 * An NSEC3 RR covers a hash when the hash sorts after its owner hash and
 * before its next hash.  The last RR in the chain wraps, ie, its owner hash
 * sorts after its next hash.
 */

static int
auth_dns_nsec3_covers(const char *owner, const char *next, const char *h)
{
	if (strcmp(owner, next) < 0)
		return strcmp(owner, h) < 0 && strcmp(h, next) < 0;

	return strcmp(owner, h) < 0 || strcmp(h, next) < 0;
}

static struct auth_dns_rrset *
auth_dns_nsec3_find(struct auth_dns_zone *z, const char *h, int cover)
{
	char owner[64], next[64];

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&z->rrset_list)) {
		struct auth_dns_rrset *rs = lws_container_of(d,
						struct auth_dns_rrset, list);
		struct auth_dns_rr *rr;

		if (rs->type != 50 || lws_dll2_is_empty(&rs->rr_list))
			continue;

		auth_dns_nsec3_owner_hash(rs->name, owner, sizeof(owner));

		if (!cover) {
			if (!strcmp(owner, h))
				return rs;
			continue;
		}

		rr = lws_container_of(lws_dll2_get_head(&rs->rr_list),
				      struct auth_dns_rr, list);

		if (!auth_dns_nsec3_next_hash(rr, next, sizeof(next)) &&
		    auth_dns_nsec3_covers(owner, next, h))
			return rs;
	} lws_end_foreach_dll(d);

	return NULL;
}

/*
 * G-288: the zone's RRsets by owner name, built once when the zone is
 * installed (the zone is not changed while it is served).  A zone can be
 * DHT-published, ie attacker-shaped, with tens of thousands of RRsets, so
 * per-query lookups by name must not walk the whole zone, let alone once per
 * NS RR of a cut, or once per label of a qname.
 */

static int
auth_dns_owner_name_cmp(const char *a, size_t al, const char *b, size_t bl)
{
	size_t n;

	AUTH_DNS_TEST_OP();

	for (n = 0; n < al && n < bl; n++) {
		int ca = tolower((unsigned char)a[n]),
		    cb = tolower((unsigned char)b[n]);

		if (ca != cb)
			return ca - cb;
	}

	return al == bl ? 0 : (al < bl ? -1 : 1);
}

/* owner name length, less any trailing dot */

static size_t
auth_dns_owner_len(const char *name)
{
	size_t nl = strlen(name);

	if (nl && name[nl - 1] == '.')
		nl--;

	return nl;
}

static int
auth_dns_owner_sort_cmp(const void *a, const void *b)
{
	const struct auth_dns_owner *oa = (const struct auth_dns_owner *)a,
				    *ob = (const struct auth_dns_owner *)b;
	int n = auth_dns_owner_name_cmp(oa->rs->name, oa->nl,
					ob->rs->name, ob->nl);

	if (n)
		return n;

	/* RRsets at one owner keep their order in the zone */

	return oa->ord < ob->ord ? -1 : (oa->ord > ob->ord ? 1 : 0);
}

static void
auth_dns_zone_index_destroy(struct auth_dns_zone_index *idx)
{
	free(idx->o);
	idx->o = NULL;
	idx->count = 0;
}

static int
auth_dns_zone_index_build(struct auth_dns_zone_index *idx,
			  struct auth_dns_zone *z)
{
	size_t n = 0;

	idx->o = NULL;
	idx->count = (size_t)lws_dll2_count(&z->rrset_list);
	if (!idx->count)
		return 0;

	idx->o = malloc(idx->count * sizeof(*idx->o));
	if (!idx->o) {
		idx->count = 0;

		return 1;
	}

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&z->rrset_list)) {
		struct auth_dns_rrset *rs = lws_container_of(d,
						struct auth_dns_rrset, list);

		idx->o[n].rs	= rs;
		idx->o[n].nl	= auth_dns_owner_len(rs->name);
		idx->o[n].ord	= (unsigned int)n;
		n++;
	} lws_end_foreach_dll(d);

	qsort(idx->o, idx->count, sizeof(*idx->o), auth_dns_owner_sort_cmp);

	return 0;
}

/*
 * The index of the first RRset owned by name (nl chars, no trailing dot),
 * or idx->count if no RRset is.  The RRsets it owns follow it in the index.
 */

static size_t
auth_dns_zone_index_find(const struct auth_dns_zone_index *idx,
			 const char *name, size_t nl)
{
	size_t lo = 0, hi = idx->count, mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (auth_dns_owner_name_cmp(idx->o[mid].rs->name,
					    idx->o[mid].nl, name, nl) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}

	if (lo < idx->count &&
	    !auth_dns_owner_name_cmp(idx->o[lo].rs->name, idx->o[lo].nl,
				     name, nl))
		return lo;

	return idx->count;
}

/* does any rrset in the zone own this (trailing-dot-insensitive) name? */

static int
auth_dns_name_exists(const struct auth_dns_zone_index *idx, const char *name)
{
	return auth_dns_zone_index_find(idx, name, auth_dns_owner_len(name)) !=
								idx->count;
}

/*
 * An uncompressed wire name (eg, an NS RR's rdata) in presentation form,
 * without the trailing dot, for looking up in the index.  Returns its length,
 * or -1 if it is malformed or has a label the presentation form could not
 * represent unambiguously.
 */

static int
auth_dns_wire_to_name(const uint8_t *w, size_t wl, char *out, size_t olen)
{
	size_t pos = 0, o = 0;

	while (pos < wl) {
		size_t l = w[pos++], n;

		if (!l)
			return pos == wl ? (int)o : -1;

		if (l > 63 || pos + l > wl || o + l + 2 > olen)
			return -1;

		if (o)
			out[o++] = '.';

		for (n = 0; n < l; n++) {
			if (w[pos + n] == '.' || !w[pos + n])
				return -1;
			out[o++] = (char)w[pos + n];
		}
		pos += l;
	}

	return -1;
}

/*
 * C-238: fill sel[] with the NSEC3 rrsets that RFC 5155 7.2 requires to deny
 * qname, returning how many were found (0 - 3).
 *
 * We used to serialize *every* NSEC3 rrset in the zone into the authority
 * section of every negative answer.  That handed each querier the complete
 * set of owner-name hashes -- offline zone walking for free, which is
 * precisely what NSEC3 exists to prevent -- and made every NXDOMAIN a
 * maximum-sized response regardless of the size of the query.
 */

static int
auth_dns_nsec3_proof(struct auth_dns_zone *z,
		     const struct auth_dns_zone_index *idx, const char *qname,
		     struct auth_dns_rrset **sel, int max)
{
	char ce[256], nc[256], wc[260], h[64];
	struct auth_dns_nsec3_params pa;
	struct auth_dns_rrset *r;
	int count = 0, n, have_nc = 0;

	if (max < LWS_AUTH_DNS_MAX_NSEC3_PROOF || auth_dns_nsec3_params(z, &pa))
		return 0;

	/*
	 * The closest encloser is the longest ancestor of qname that exists
	 * in the zone (qname itself in the NODATA case); the next closer
	 * name is the ancestor one label below that.
	 */

	lws_strncpy(ce, qname, sizeof(ce));
	nc[0] = '\0';

	while (ce[0] && !auth_dns_name_exists(idx, ce)) {
		const char *dot = strchr(ce, '.');

		lws_strncpy(nc, ce, sizeof(nc));
		have_nc = 1;

		if (!dot) {
			ce[0] = '\0';
			break;
		}

		memmove(ce, dot + 1, strlen(dot + 1) + 1);
	}

	if (!ce[0])
		return 0;

	if (!have_nc) {
		/* NODATA: the name exists, prove the type at it does not */

		if (!auth_dns_nsec3_hash(qname, &pa, h, sizeof(h)) &&
		    (r = auth_dns_nsec3_find(z, h, 0)) != NULL)
			sel[count++] = r;

		return count;
	}

	if (!auth_dns_nsec3_hash(ce, &pa, h, sizeof(h)) &&
	    (r = auth_dns_nsec3_find(z, h, 0)) != NULL)
		sel[count++] = r;

	if (!auth_dns_nsec3_hash(nc, &pa, h, sizeof(h)) &&
	    (r = auth_dns_nsec3_find(z, h, 1)) != NULL) {
		for (n = 0; n < count && sel[n] != r; n++)
			;
		if (n == count)
			sel[count++] = r;
	}

	lws_snprintf(wc, sizeof(wc), "*.%s", ce);

	if (!auth_dns_nsec3_hash(wc, &pa, h, sizeof(h)) &&
	    (r = auth_dns_nsec3_find(z, h, 1)) != NULL) {
		for (n = 0; n < count && sel[n] != r; n++)
			;
		if (n == count)
			sel[count++] = r;
	}

	return count;
}

/*
 * Our OPT pseudo-RR (RFC 6891), answering EDNS0 with EDNS0 and echoing DO
 */

static uint8_t *
auth_dns_opt(uint8_t *rp, int do_bit)
{
	*rp++ = 0;				/* root name */
	*rp++ = 0; *rp++ = 41;			/* type OPT */
	*rp++ = (uint8_t)(LWS_AUTH_DNS_UDP_MAX >> 8);
	*rp++ = (uint8_t)(LWS_AUTH_DNS_UDP_MAX & 0xff); /* our UDP size */
	*rp++ = 0; *rp++ = 0;			/* ext rcode, version */
	*rp++ = do_bit ? 0x80 : 0; *rp++ = 0;	/* DO */
	*rp++ = 0; *rp++ = 0;			/* rdlen */

	return rp;
}

/*
 * G-289 / G-280: compose a truncated response at \p hdr, whose ID is already
 * written: \p rflags with TC added, the question echoed and nothing else but,
 * for an EDNS0 querier, our OPT.  A response that does not fit is sent like
 * this, never with whatever part of it did fit: no partial RRset or proof
 * for a resolver to use, no bytes outside what the section counts cover,
 * and the querier retries over TCP (RFC 2181 9, RFC 7766).
 *
 * Returns where the response ends, or NULL if even that does not fit.
 */

static uint8_t *
auth_dns_truncated(uint8_t *hdr, uint8_t *dbuf, size_t max_buf,
		   uint16_t rflags, const uint8_t *qsec, size_t qlen,
		   int edns, int do_bit)
{
	uint8_t *rp = hdr + 12;

	if (lws_ptr_diff_size_t(rp, dbuf) + qlen +
				(edns ? LWS_AUTH_DNS_OPT_LEN : 0) > max_buf)
		return NULL;

	lws_ser_wu16be(hdr + 2, (uint16_t)(rflags | 0x0200)); /* TC */
	memset(hdr + 4, 0, 8);
	hdr[5] = 1;				/* QDCOUNT */
	memmove(rp, qsec, qlen);
	rp += qlen;

	if (edns) {
		rp = auth_dns_opt(rp, do_bit);
		hdr[11] = 1;			/* ARCOUNT */
	}

	return rp;
}

/*
 * Emit every RR of \p rs, or with \p sigs, the RRSIGs at its owner covering
 * it instead.  Returns how many were emitted, or -1 if they did not all fit.
 */

static int
auth_dns_emit_rrset(uint8_t **rp, uint8_t *dbuf, size_t max_buf,
		    struct auth_dns_zone *z, struct auth_dns_rrset *rs, int sigs)
{
	int n = 0;

	if (!sigs) {
		lws_start_foreach_dll(struct lws_dll2 *, d,
				      lws_dll2_get_head(&rs->rr_list)) {
			struct auth_dns_rr *rr = lws_container_of(d,
						struct auth_dns_rr, list);

			if (!rr->wire_rdata)
				continue;
			if (auth_dns_emit_rr(rp, dbuf, max_buf, rs, rr,
					     z->origin))
				return -1;
			n++;
		} lws_end_foreach_dll(d);

		return n;
	}

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&z->rrset_list)) {
		struct auth_dns_rrset *sg = lws_container_of(d,
						struct auth_dns_rrset, list);

		if (sg->type != 46 || strcmp(sg->name, rs->name))
			continue;

		lws_start_foreach_dll(struct lws_dll2 *, d2,
				      lws_dll2_get_head(&sg->rr_list)) {
			struct auth_dns_rr *rr = lws_container_of(d2,
						struct auth_dns_rr, list);

			if (!rr->wire_rdata || rr->wire_rdata_len < 2 ||
			    lws_ser_ru16be(rr->wire_rdata) != rs->type)
				continue;
			if (auth_dns_emit_rr(rp, dbuf, max_buf, sg, rr,
					     z->origin))
				return -1;
			n++;
		} lws_end_foreach_dll(d2);
	} lws_end_foreach_dll(d);

	return n;
}

/*
 * RFC 1034 4.3.2 / RFC 4035 3.1.4: the zone is not authoritative for a name
 * at or below one of its zone cuts (except for the DS RRset at the cut), the
 * child zone's servers are.  So whatever the zone text has there, glue or
 * occluded data, is never answered: the querier is referred to the child,
 * with no AA and an empty answer section, the cut's NS RRset in the authority
 * section and, for a DNSSEC querier, the signed DS RRset there or else the
 * signed NSEC3 proving there is none (RFC 5155 7.2.7), and the addresses the
 * zone has for the name servers in the additional section.
 *
 * The response header is at \p hdr, whose ID is already written; \p qsec /
 * \p qlen is the question section to echo.  Returns where the response
 * ends, or NULL if not even the header and question fit.  A referral that
 * does not fit whole is sent truncated, with only the question.
 */

static uint8_t *
auth_dns_referral(uint8_t *hdr, uint8_t *dbuf, size_t max_buf,
		  uint16_t qflags, const uint8_t *qsec, size_t qlen,
		  struct auth_dns_zone *z,
		  const struct auth_dns_zone_index *idx,
		  struct auth_dns_rrset *cut, int do_bit, int edns)
{
	uint16_t rflags = (uint16_t)(0x8000 | (qflags & 0x0100)); /* RD */
	struct auth_dns_rrset *ds = NULL;
	int nsc = 0, arc = 0, n, trunc = 0;
	uint8_t *rp = hdr + 12;
	size_t lim;

	if (lws_ptr_diff_size_t(rp, dbuf) + qlen +
			(edns ? LWS_AUTH_DNS_OPT_LEN : 0) > max_buf)
		return NULL;

	/* the RRsets leave room for the OPT */
	lim = max_buf - (edns ? LWS_AUTH_DNS_OPT_LEN : 0);

	memset(hdr + 2, 0, 10);
	hdr[5] = 1; /* QDCOUNT */
	memcpy(rp, qsec, qlen);
	rp += qlen;

	n = auth_dns_emit_rrset(&rp, dbuf, lim, z, cut, 0);
	if (n < 0)
		trunc = 1;
	else
		nsc += n;

	if (do_bit && !trunc) {
		struct auth_dns_rrset *proof = NULL;

		lws_start_foreach_dll(struct lws_dll2 *, d,
				      lws_dll2_get_head(&z->rrset_list)) {
			struct auth_dns_rrset *rs = lws_container_of(d,
						struct auth_dns_rrset, list);

			if (rs->type == 43 && !strcmp(rs->name, cut->name)) {
				ds = rs;
				break;
			}
		} lws_end_foreach_dll(d);

		if (ds)
			proof = ds;
		else {
			struct auth_dns_nsec3_params pa;
			char h[64];

			if (!auth_dns_nsec3_params(z, &pa) &&
			    !auth_dns_nsec3_hash(cut->name, &pa, h, sizeof(h)))
				proof = auth_dns_nsec3_find(z, h, 0);
		}

		if (proof) {
			n = auth_dns_emit_rrset(&rp, dbuf, lim, z, proof, 0);
			if (n >= 0) {
				nsc += n;
				n = auth_dns_emit_rrset(&rp, dbuf, lim, z,
							proof, 1);
			}
			if (n < 0)
				trunc = 1;
			else
				nsc += n;
		}
	}

	/*
	 * The addresses the zone has for the name servers it refers to: each
	 * NS target is looked up by name in the zone's index, so this costs
	 * a few compares per NS RR, however many RRsets the zone has.  The NS
	 * RRs themselves all fitted in the response, which bounds their count.
	 */

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&cut->rr_list)) {
		struct auth_dns_rr *ns = lws_container_of(d,
					struct auth_dns_rr, list);
		char target[256];
		size_t i;
		int tl;

		if (trunc)
			break;

		if (!ns->wire_rdata)
			continue;

		tl = auth_dns_wire_to_name(ns->wire_rdata, ns->wire_rdata_len,
					   target, sizeof(target));
		if (tl < 0)
			continue;

		for (i = auth_dns_zone_index_find(idx, target, (size_t)tl);
		     i < idx->count && !trunc &&
		     !auth_dns_owner_name_cmp(idx->o[i].rs->name,
					      idx->o[i].nl, target,
					      (size_t)tl); i++) {
			struct auth_dns_rrset *rs = idx->o[i].rs;

			if (rs->type != 1 && rs->type != 28)
				continue;

			n = auth_dns_emit_rrset(&rp, dbuf, lim, z, rs, 0);
			if (n < 0)
				trunc = 1;
			else
				arc += n;
		}
	} lws_end_foreach_dll(d);

	/* an incomplete referral is not one: have the querier use TCP */
	if (trunc)
		return auth_dns_truncated(hdr, dbuf, max_buf, rflags, qsec,
					  qlen, edns, do_bit);

	/* answer EDNS with EDNS, echoing DO; room was left for it */

	if (edns) {
		rp = auth_dns_opt(rp, do_bit);
		arc++;
	}

	lws_ser_wu16be(hdr + 2, rflags);
	lws_ser_wu16be(hdr + 8, (uint16_t)nsc);
	lws_ser_wu16be(hdr + 10, (uint16_t)arc);

	return rp;
}

/*
 * G-289: one network prefix's response budget, a token bucket refilled at
 * rrl-responses-per-second up to rrl-burst
 */

struct auth_dns_rrl_entry {
	lws_dll2_t	hash_list;	/* in its vhd->rrl_hash bucket */
	lws_dll2_t	lru_list;	/* in vhd->rrl_lru, latest first */
	lws_usec_t	last;		/* when tokens was last refilled */
	uint64_t	tokens;		/* in thousandths of a response */
	uint32_t	over;		/* queries over budget in a row */
	uint8_t		key[LWS_AUTH_DNS_RRL_KEY_LEN];
	uint8_t		key_len;
};

enum {
	AUTH_DNS_RRL_ANSWER,
	AUTH_DNS_RRL_SLIP,
	AUTH_DNS_RRL_DROP,
};

struct auth_dns_cache_entry {
	lws_dll2_t list;
	struct auth_dns_zone zone;
	time_t ttl_expiry;
	time_t sig_expiry;
	uint64_t serial;
	char filename[256];

	lws_sorted_usec_list_t sul_subscribe;
	struct per_vhost_data__auth_dns *vhd;

	/*
	 * G-290: the operator provisioned this zone, it came from the
	 * zone-dir scan (or is a DHT update of one that did).  It is held
	 * until it expires, never evicted to make room for DHT-fetched
	 * zones, and does not count against cache-max-zones.
	 */
	uint8_t is_local;

	/* G-288: the zone's RRsets by owner name */
	struct auth_dns_zone_index idx;
};

/* G-508 / G-535: a token bucket for starting DHT zone fetches */

struct auth_dns_fetch_bucket {
	lws_usec_t	refilled;	/* when tokens was last refilled */
	unsigned int	tokens;
};

/* G-535: one source host's fetch bucket */

struct auth_dns_fetch_host {
	lws_dll2_t			list;	/* in vhd->dht_fetch_hosts,
						 * latest first */
	struct auth_dns_fetch_bucket	b;
	char				key[LWS_HOST_KEY_LEN];
};

struct per_vhost_data__auth_dns {
	struct lws_context *context;
	struct lws_vhost *vhost;
	const struct lws_protocols *protocol;
	char zone_dir[1024];
	uint32_t dht_max_pending;
	uint32_t dht_tcp_reserve;	/* of dht_max_pending, G-689 */
	uint32_t cache_max_zones;
	uint32_t cached_zones;	/* zones entries that are not is_local */
	const struct lws_dht_dnssec_ops *dht_ops;
	lws_dll2_owner_t zones;
	lws_dll2_owner_t pending_queries;
	lws_sorted_usec_list_t sul_evict;
	/* registering for verified zones, until lws-dht-dnssec takes it */
	lws_sorted_usec_list_t sul_dht_reg;
	unsigned int dht_reg_tries;

	/*
	 * C-239: count of distinct domains in pending_queries, maintained
	 * incrementally.  It used to be recomputed by a nested walk of the
	 * (up to 1024-entry) queue on every cache-missing query, ie, O(n^2)
	 * strcmp() on the event loop thread driven by unauthenticated UDP.
	 */
	uint32_t pending_unique_domains;

	/* G-508: token bucket for starting DHT zone fetches, all sources */
	struct auth_dns_fetch_bucket dht_fetch;
	/*
	 * G-535: and each source host's, struct auth_dns_fetch_host, UDP
	 * and (G-571) TCP sources apart
	 */
	lws_dll2_owner_t dht_fetch_hosts;
	lws_dll2_owner_t dht_fetch_hosts_tcp;

	/*
	 * G-289: UDP response rate limiting, per source network prefix.
	 * rrl_rate 0 means it is off.
	 */
	lws_dll2_owner_t	*rrl_hash;	/* rrl_buckets of them */
	lws_dll2_owner_t	rrl_lru;	/* every entry, latest first */
	lws_sorted_usec_list_t	sul_rrl_log;
	uint32_t		rrl_rate;	/* responses / s */
	uint32_t		rrl_burst;	/* responses */
	uint32_t		rrl_slip;	/* every Nth limited one is TC */
	uint32_t		rrl_table;	/* max prefixes tracked */
	uint32_t		rrl_buckets;	/* power of two */
	uint32_t		rrl_seed;
	uint32_t		rrl_v4_prefix;
	uint32_t		rrl_v6_prefix;
	/* since the last aggregate log line */
	uint32_t		rrl_dropped;
	uint32_t		rrl_slipped;
	uint32_t		rrl_newly_limited;

	/* DNSBL tracking */
	int has_dnsbl;                     /* 1 if we have any DNSBLs configured */
	char dnsbl_list[256];              /* Comma-separated list of DNSBL domains */
	int dnsbl_count;                   /* Total number of configured DNSBL domains */
	char *dnsbl[16];                   /* Pointers into dnsbl_list */
	lws_dll2_owner_t dnsbl_cache;      /* Cache of DNSBL lookups */
	lws_dll2_owner_t pending_dnsbl;    /* Queries waiting for DNSBL completion */
};

struct pending_dns_query {
	lws_dll2_t list;
	struct per_vhost_data__auth_dns *vhd;
	struct lws *wsi;
	lws_sockaddr46 sa46_peer;
	int is_tcp;
	char domain[256];
	uint8_t packet[512];
	size_t packet_len;

	/*
	 * ^ up to here the layout must stay identical to struct
	 * pending_dnsbl_query, LWS_CALLBACK_USER casts either kind to this
	 * type and reads only that common prefix
	 */

	/*
	 * the source host, keyed as for its fetch tokens (auth_dns_src_key());
	 * the per-source limits compare is_tcp as well, counting TCP and UDP
	 * sources apart
	 */
	char src_key[LWS_HOST_KEY_LEN];
	lws_sorted_usec_list_t sul_timeout;
	/* when the domain's first query gives up waiting, G-689 */
	lws_usec_t deadline;
};

struct dnsbl_cache_entry {
	lws_dll2_t list;
	lws_sorted_usec_list_t sul_expire;
	char target[256]; /* the domain or reversed IP checked */
	int is_blacklisted; /* 1 if known to be blacklisted */
};

struct pending_dnsbl_query {
	lws_dll2_t list;
	struct per_vhost_data__auth_dns *vhd;
	struct lws *wsi;
	lws_sockaddr46 sa46_peer;
	int is_tcp;
	char domain[256];
	uint8_t packet[512];
	size_t packet_len;

	lws_sorted_usec_list_t sul_timeout;

	int pending_lookups;
	int is_blacklisted; /* 1 if any lookup came back positive */
};

struct per_session_data__auth_dns {
	unsigned char rx_buf[1024];
	int rx_len;
	unsigned char buf[LWS_PRE + 4096];
	int len;
};

/*
 * C-240: qname and everything derived from it comes straight off the wire,
 * and a DNS label may contain any octet, including newlines and terminal
 * escapes.  Nothing wire-derived may reach a log line without passing
 * through lws_json_purify() first, and per-query lines are info level so an
 * unauthenticated peer cannot drive the operator's log volume.
 */

static void
extract_base_domain(const char *qname, char *base, size_t max)
{
#if (_LWS_ENABLED_LOGS & LLL_INFO)
	char pn[512];
#endif
	int dots = 0;
	const char *p = qname + strlen(qname) - 1;

	if (p >= qname && *p == '.')
		p--;

	while (p >= qname) {
		if (*p == '.') {
			dots++;
			if (dots == 2) {
				p++;
				break;
			}
		}
		p--;
	}

	if (p < qname) p = qname;
	lws_strncpy(base, p, max);

	int bl = (int)strlen(base);
	if (bl > 0 && base[bl - 1] == '.')
		base[bl - 1] = '\0';

#if (_LWS_ENABLED_LOGS & LLL_INFO)
	lwsl_info("%s: Extracted base domain '%s'\n", __func__,
		  lws_json_purify(pn, base, (int)sizeof(pn), NULL));
#endif
}

/*
 * G-289: the response rate limiting key for a UDP source, its network
 * prefix: by default /24 for IPv4 (including v4-mapped IPv6 sources) and
 * /56 for IPv6, the sizes of allocation one party usually controls, so one
 * querier, or the victim whose address a reflection attack spoofs, has one
 * budget however it varies its address inside that.
 *
 * A datagram's source address is only hearsay, anyone can write it.  This
 * is the one place that decides what a source is, so it is where the peer
 * stack's credibility levels can be consulted when they reach the plugin.
 *
 * Fills \p key (LWS_AUTH_DNS_RRL_KEY_LEN) and returns its used length.
 */

static size_t
auth_dns_rrl_key(const struct per_vhost_data__auth_dns *vhd,
		 const lws_sockaddr46 *sa46, uint8_t *key)
{
	const uint8_t *a = (const uint8_t *)&sa46->sa4.sin_addr;
	unsigned int bits = vhd->rrl_v4_prefix, n, len;

	key[0] = 4;

#if defined(LWS_WITH_IPV6)
	if (sa46->sa4.sin_family == AF_INET6) {
		static const uint8_t v4mapped[] = {
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
		};

		a = sa46->sa6.sin6_addr.s6_addr;
		if (!memcmp(a, v4mapped, sizeof(v4mapped)))
			a += sizeof(v4mapped);
		else {
			key[0] = 6;
			bits = vhd->rrl_v6_prefix;
		}
	}
#endif

	len = (bits + 7) / 8;
	for (n = 0; n < len; n++)
		key[1 + n] = a[n];
	if (bits & 7)
		key[len] = (uint8_t)(key[len] & (0xff00 >> (bits & 7)));

	return 1 + len;
}

static void
auth_dns_rrl_log_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__auth_dns *vhd = lws_container_of(sul,
				struct per_vhost_data__auth_dns, sul_rrl_log);

	lwsl_vhost_notice(vhd->vhost, "rate limiting: in the last %ds, %u "
			  "source prefixes went over %u answers/s, %u answers "
			  "dropped, %u sent truncated",
			  (int)(LWS_AUTH_DNS_RRL_LOG_US / LWS_US_PER_SEC),
			  (unsigned int)vhd->rrl_newly_limited,
			  (unsigned int)vhd->rrl_rate,
			  (unsigned int)vhd->rrl_dropped,
			  (unsigned int)vhd->rrl_slipped);

	vhd->rrl_newly_limited = vhd->rrl_dropped = vhd->rrl_slipped = 0;
}

static void
auth_dns_rrl_destroy(struct per_vhost_data__auth_dns *vhd)
{
	lws_sul_cancel(&vhd->sul_rrl_log);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->rrl_lru)) {
		struct auth_dns_rrl_entry *e = lws_container_of(d,
					struct auth_dns_rrl_entry, lru_list);

		lws_dll2_remove(&e->hash_list);
		lws_dll2_remove(&e->lru_list);
		free(e);
	} lws_end_foreach_dll_safe(d, d1);

	free(vhd->rrl_hash);
	vhd->rrl_hash = NULL;
}

/*
 * G-289: decide whether a UDP query from \p sa46 is answered.  Each source
 * prefix has a token bucket; while it has a token the query is answered.
 * Over budget, every rrl-slip'th query is answered with an empty TC=1
 * response, so a real resolver sharing the prefix retries over TCP (which
 * is not limited, its source is not spoofable), and the rest are dropped.
 * A spoofed flood towards a victim therefore reflects at most the budget,
 * plus header-and-question-sized truncated answers.
 *
 * The tracked prefixes are bounded by rrl-table-size, recycling the least
 * recently seen one.  What was limited is logged in aggregate, never per
 * packet.
 */

static int
auth_dns_rrl(struct per_vhost_data__auth_dns *vhd, const lws_sockaddr46 *sa46)
{
	struct auth_dns_rrl_entry *e = NULL;
	uint8_t key[LWS_AUTH_DNS_RRL_KEY_LEN];
	lws_usec_t now = lws_now_usecs();
	uint64_t cap;
	uint32_t h = 2166136261u ^ vhd->rrl_seed; /* FNV-1a, seeded */
	size_t kl, n;

	if (!vhd->rrl_rate || !vhd->rrl_hash)
		return AUTH_DNS_RRL_ANSWER;

	kl = auth_dns_rrl_key(vhd, sa46, key);
	for (n = 0; n < kl; n++)
		h = (h ^ key[n]) * 16777619u;
	h &= vhd->rrl_buckets - 1;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->rrl_hash[h])) {
		struct auth_dns_rrl_entry *f = lws_container_of(d,
					struct auth_dns_rrl_entry, hash_list);

		if (f->key_len == kl && !memcmp(f->key, key, kl)) {
			e = f;
			break;
		}
	} lws_end_foreach_dll(d);

	cap = (uint64_t)vhd->rrl_burst * 1000;

	if (!e) {
		if (vhd->rrl_lru.count >= vhd->rrl_table) {
			/* forget the prefix we heard from least recently */
			e = lws_container_of(lws_dll2_get_tail(&vhd->rrl_lru),
					     struct auth_dns_rrl_entry,
					     lru_list);
			lws_dll2_remove(&e->hash_list);
			lws_dll2_remove(&e->lru_list);
		} else {
			e = malloc(sizeof(*e));
			if (!e)
				/* no state to judge it by: not answered */
				return AUTH_DNS_RRL_DROP;
		}

		memset(e, 0, sizeof(*e));
		memcpy(e->key, key, kl);
		e->key_len = (uint8_t)kl;
		e->tokens = cap;
		e->last = now;
		lws_dll2_add_head(&e->hash_list, &vhd->rrl_hash[h]);
	} else
		lws_dll2_remove(&e->lru_list);

	lws_dll2_add_head(&e->lru_list, &vhd->rrl_lru);

	if (now > e->last) {
		/* rrl_rate tokens / s is rrl_rate thousandths / ms */
		uint64_t add = ((uint64_t)(now - e->last) * vhd->rrl_rate) /
								LWS_US_PER_MS;

		e->tokens = e->tokens + add > cap ? cap : e->tokens + add;
		e->last = now;
	}

	if (e->tokens >= 1000) {
		e->tokens -= 1000;
		e->over = 0;

		return AUTH_DNS_RRL_ANSWER;
	}

	if (!e->over++)
		vhd->rrl_newly_limited++;

	if (!lws_dll2_owner(&vhd->sul_rrl_log.list))
		lws_sul_schedule(vhd->context, 0, &vhd->sul_rrl_log,
				 auth_dns_rrl_log_cb, LWS_AUTH_DNS_RRL_LOG_US);

	if (vhd->rrl_slip && !(e->over % vhd->rrl_slip)) {
		vhd->rrl_slipped++;

		return AUTH_DNS_RRL_SLIP;
	}

	vhd->rrl_dropped++;

	return AUTH_DNS_RRL_DROP;
}

static void
auth_dns_sul_subscribe_cb(lws_sorted_usec_list_t *sul)

{
	struct auth_dns_cache_entry *ce = lws_container_of(sul, struct auth_dns_cache_entry, sul_subscribe);

	if (ce->vhd && ce->vhd->dht_ops && ce->vhd->dht_ops->subscribe_zone) {
		lwsl_info("%s: Refreshing DHT subscription for %s\n", __func__, ce->zone.origin);
		ce->vhd->dht_ops->subscribe_zone(ce->vhd->vhost, ce->zone.origin);

		/* Reschedule for 45 mins since DHT expires them in 60 mins */
		lws_sul_schedule(ce->vhd->context, 0, &ce->sul_subscribe,
				 auth_dns_sul_subscribe_cb, 45 * 60 * LWS_US_PER_SEC);
	}
}

/*
 * Every cache entry goes on and comes off vhd->zones through these, so
 * vhd->cached_zones stays the count of the evictable (DHT-fetched) ones.
 *
 * G-290: nothing here touches the zone dir.  DHT-fetched zones only ever
 * live in memory, and the files in the zone dir are the operator's: the
 * plugin reads them and never deletes them, whatever happens to the
 * in-memory copy.
 */

/*
 * Start serving ce's zone.  Returns nonzero, having taken nothing, if its
 * index could not be built: the caller still owns ce and its zone.
 */

static int
auth_dns_ce_add(struct per_vhost_data__auth_dns *vhd,
		struct auth_dns_cache_entry *ce)
{
	if (auth_dns_zone_index_build(&ce->idx, &ce->zone)) {
		lwsl_err("%s: OOM indexing zone %s\n", __func__,
			 ce->zone.origin);

		return 1;
	}

	ce->vhd = vhd;
	lws_dll2_add_head(&ce->list, &vhd->zones);
	if (!ce->is_local)
		vhd->cached_zones++;

	return 0;
}

static void
auth_dns_ce_destroy(struct auth_dns_cache_entry *ce)
{
	if (!ce->is_local && ce->vhd && ce->vhd->cached_zones)
		ce->vhd->cached_zones--;

	lws_sul_cancel(&ce->sul_subscribe);
	auth_dns_zone_index_destroy(&ce->idx);
	lws_auth_dns_free_zone(&ce->zone);
	lws_dll2_remove(&ce->list);
	free(ce);
}

/*
 * Cache admission control: drop the least recently used DHT-fetched zone
 * (fresh and queried entries go on the head).  Zones the operator
 * provisioned are not candidates.  Returns nonzero if there was nothing
 * evictable.
 */

static int
auth_dns_evict_oldest(struct per_vhost_data__auth_dns *vhd)
{
	lws_start_foreach_dll_back(struct lws_dll2 *, d,
				   lws_dll2_get_tail(&vhd->zones)) {
		struct auth_dns_cache_entry *ce = lws_container_of(d,
					struct auth_dns_cache_entry, list);

		if (!ce->is_local) {
			/* we stop iterating as soon as we touched the list */
			auth_dns_ce_destroy(ce);
			return 0;
		}
	} lws_end_foreach_dll_back(d);

	return 1;
}

/*
 * F-055: cache entries mint a filename label from the zone origin,
 * <origin>_<ttl-expiry>_<sig-expiry>_<serial>.zone, that is later used to
 * prefix-match other cache entries.  Restrict the origin part to
 * presentation-format DNS names
 * without underscores, so '_' can only act as the decorator separator and
 * the prefix matching cannot be made ambiguous (eg, a zone for
 * "a_b.example" matching victim prefix "a_").
 */
static int
auth_dns_zone_origin_valid(const char *origin)
{
	size_t i, len = strlen(origin), label = 0;

	if (!len || len > 253)
		return 0;

	for (i = 0; i < len; i++) {
		char c = origin[i];

		if (c == '.') {
			if (!label || label > 63)
				return 0;
			label = 0;
			continue;
		}

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '-'))
			return 0;
		label++;
	}

	/* final label may be empty only for a single trailing root dot */
	return label || origin[len - 1] == '.';
}

/*
 * F-055: the init dir-scan only accepts zone files named in the decorated
 * <origin>_<ttl-expiry>_<sig-expiry>_<serial>.zone shape the plugin itself
 * labels cache entries with; filenames other than that shape are not
 * trusted for cache admission regardless of their content.
 *
 * Returns 0 and fills \p origin and the numeric fields from \p name when it
 * has exactly that shape, else nonzero.
 */
static int
auth_dns_zone_filename_parse(const char *name, char *origin, size_t origin_len,
			     unsigned long long *ttl_exp,
			     unsigned long long *sig_exp,
			     unsigned long long *serial)
{
	unsigned long long *field[3] = { serial, sig_exp, ttl_exp };
	size_t len = strlen(name), e, s;
	int f;

	if (len < 12 || memcmp(&name[len - 5], ".zone", 5))
		return 1;

	/* from the right: serial, sig expiry, ttl expiry, '_' delimited */

	e = len - 5;
	for (f = 0; f < 3; f++) {
		s = e;
		while (s > 0 && isdigit((unsigned char)name[s - 1]))
			s--;
		if (s == e || e - s > 20)
			return 1;	/* empty or silly-sized numeric field */
		if (!s || name[s - 1] != '_')
			return 1;
		*field[f] = 0;
		{
			size_t i;

			for (i = s; i < e; i++)
				*field[f] = (*field[f] * 10) +
					(unsigned long long)(name[i] - '0');
		}
		e = s - 1;
	}

	if (!e || e + 1 > origin_len)
		return 1;
	memcpy(origin, name, e);
	origin[e] = '\0';

	return !auth_dns_zone_origin_valid(origin);
}

static int
auth_dns_dir_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct per_vhost_data__auth_dns *vhd = (struct per_vhost_data__auth_dns *)user;
	char filepath[1024];
	char name[256];		/* same size as auth_dns_cache_entry.filename */
	char origin[256];
	unsigned long long ttl_exp, sig_exp, serial;
	int fd;
	size_t len;
	char *buf;
	struct auth_dns_cache_entry *ce;
	struct stat st;

	lwsl_notice("%s: check %s (type %d)\n", __func__, lde->name, lde->type);

	if (lde->type != LDOT_UNKNOWN && lde->type != LDOT_FILE)
		return 0;

	len = strlen(lde->name);
	if (len >= sizeof(name)) {
		lwsl_notice("%s: name too long\n", __func__);
		return 0;
	}
	lws_strncpy(name, lde->name, sizeof(name));

	/*
	 * F-055: with DHT integration initial loads come ad-hoc anyway; only
	 * the plugin's own decorated filename shape is admitted from the
	 * local dir scan
	 */
	if (auth_dns_zone_filename_parse(name, origin, sizeof(origin),
					 &ttl_exp, &sig_exp, &serial)) {
		lwsl_notice("%s: ignoring zone file with foreign name %s\n",
				__func__, name);
		return 0;
	}

	lws_snprintf(filepath, sizeof(filepath), "%s/%s", dirpath, name);

	fd = open(filepath, O_RDONLY | O_NOFOLLOW);
	if (fd < 0) { lwsl_notice("open failed\n"); return 0; }

	if (fstat(fd, &st) < 0 || st.st_size <= 0 || st.st_size >= LWS_AUTH_DNS_MAX_ZONE_SIZE) {
		lwsl_notice("fstat failed or size invalid\n");
		close(fd);
		return 0;
	}

	/*
	 * F-055: everything loaded from here is served as authoritative data;
	 * only files the service uid owns, that nobody else can write, are
	 * admitted
	 */
	if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
	    (st.st_mode & (S_IWGRP | S_IWOTH))) {
		lwsl_notice("%s: refusing foreign or group/world-writable zone file %s\n",
				__func__, lde->name);
		close(fd);
		return 0;
	}

	buf = malloc((size_t)st.st_size + 1);
	if (!buf) {
		close(fd);
		return 0;
	}

	if (read(fd, buf, (size_t)st.st_size) != st.st_size) {
		lwsl_notice("read failed\n");
		free(buf);
		close(fd);
		return 0;
	}
	buf[st.st_size] = '\0';
	close(fd);

	lwsl_notice("read zone file %s size %d\n", filepath, (int)st.st_size);

	ce = malloc(sizeof(*ce));
	if (!ce) {
		free(buf);
		return 0;
	}
	memset(ce, 0, sizeof(*ce));
	lws_strncpy(ce->filename, name, sizeof(ce->filename));

	ce->serial = serial;
	ce->sig_expiry = (time_t)sig_exp;
	ce->ttl_expiry = (time_t)ttl_exp;

	time_t now = time(NULL);
	if ((ce->ttl_expiry && now >= ce->ttl_expiry) ||
	    (ce->sig_expiry && now >= ce->sig_expiry)) {
		/* G-290: the file is the operator's to replace, not ours */
		lwsl_notice("%s: zone file %s has expired, not loading it\n",
			    __func__, lde->name);
		free(ce);
		free(buf);
		return 0;
	}

	if (lws_auth_dns_parse_zone_buf(buf, (size_t)st.st_size, &ce->zone)) {
		lwsl_notice("parse failed\n");
		lws_auth_dns_free_zone(&ce->zone);
		free(ce);
		free(buf);
		return 0;
	}
	free(buf);

	/*
	 * The filename's label is what later updates of this zone match it
	 * by, so the zone inside has to be that domain's alone
	 */
	if (lws_auth_dns_zone_check_origin(&ce->zone, origin)) {
		lwsl_notice("%s: zone file %s is not exactly zone %s\n",
			    __func__, name, origin);
		lws_auth_dns_free_zone(&ce->zone);
		free(ce);
		return 0;
	}

	/*
	 * G-290: the operator's zones are all served, cache-max-zones only
	 * bounds how many DHT-fetched zones are held alongside them
	 */
	ce->is_local = 1;
	if (auth_dns_ce_add(vhd, ce)) {
		lws_auth_dns_free_zone(&ce->zone);
		free(ce);
		return 0;
	}

	lwsl_info("Parsed zone %s from %s (serial %llu, ttl_exp %llu, sig_exp %llu)\n",
		ce->zone.origin, filepath, (unsigned long long)ce->serial,
		(unsigned long long)ce->ttl_expiry, (unsigned long long)ce->sig_expiry);

	if (vhd->dht_ops && vhd->dht_ops->subscribe_zone) {
		/* Kick off initial subscription and schedule rolling updates */
		lwsl_notice("%s: Triggering DHT subscription for %s\n", __func__, ce->zone.origin);
		vhd->dht_ops->subscribe_zone(vhd->vhost, ce->zone.origin);
		lws_sul_schedule(vhd->context, 0, &ce->sul_subscribe,
				 auth_dns_sul_subscribe_cb, 45 * 60 * LWS_US_PER_SEC);
	} else {
		lwsl_notice("%s: No DHT ops for subscription of %s\n", __func__, ce->zone.origin);
	}

	return 0;
}

static void
auth_dns_local_zone_cb(void *opaque, const char *domain, const char *payload_path)
{
	struct per_vhost_data__auth_dns *vhd = (struct per_vhost_data__auth_dns *)opaque;
	uint8_t replaces_local = 0;

	int fpin = open(payload_path, O_RDONLY);
	if (fpin >= 0) {
		struct stat st;
		if (fstat(fpin, &st) == 0 && st.st_size > 0 && st.st_size < LWS_AUTH_DNS_MAX_ZONE_SIZE) {
			char *buf = malloc((size_t)st.st_size + 1);
			if (buf && read(fpin, buf, (size_t)st.st_size) == st.st_size) {
				buf[st.st_size] = '\0';

				struct lws_auth_dns_zone_validity zv;
				struct auth_dns_zone z;
				memset(&z, 0, sizeof(z));
				uint64_t serial = 0;
				time_t sig_expiry = 0;
				time_t default_ttl = 3600;

				if (!lws_auth_dns_parse_zone_buf(buf, (size_t)st.st_size, &z)) {
					/*
					 * G-117: the zone is installed under
					 * its origin, so that has to be the
					 * domain the payload was verified as,
					 * as this parser sees it: one $ORIGIN,
					 * that one, and nothing outside it
					 */
					if (!domain ||
					    lws_auth_dns_zone_check_origin(&z, domain)) {
						lwsl_notice("%s: refusing zone handed "
							    "over as %s\n", __func__,
							    domain ? domain : "(none)");
						lws_auth_dns_free_zone(&z);
						free(buf);
						close(fpin);
						return;
					}

					if (z.default_ttl[0]) default_ttl = (time_t)atoi(z.default_ttl);

					/*
					 * G-505: it is served for as long as
					 * its RRSIGs are valid, so it must have
					 * them, and be in date now: a zone with
					 * none used to be given a made-up life
					 */
					if (lws_auth_dns_zone_validity(&z, time(NULL),
							LWS_AUTH_DNS_RRSIG_SKEW_SECS,
							&zv)) {
						lwsl_notice("%s: refusing zone handed "
							    "over as %s: unsigned or "
							    "out of date\n", __func__,
							    domain);
						lws_auth_dns_free_zone(&z);
						free(buf);
						close(fpin);
						return;
					}
					serial = zv.serial;
					sig_expiry = zv.expiration;

					time_t ttl_expiry = time(NULL) + default_ttl;

					char clean_origin[256];
					lws_strncpy(clean_origin, z.origin, sizeof(clean_origin));
					int col = (int)strlen(clean_origin);
					if (col > 0 && clean_origin[col - 1] == '.') {
						clean_origin[col - 1] = '\0';
						col--;
					}

					/*
					 * F-055: the origin becomes the cache
					 * entry's filename label, which is
					 * used to prefix-match other entries;
					 * keep it to unambiguous
					 * presentation-format DNS names
					 */
					if (!auth_dns_zone_origin_valid(clean_origin)) {
						lwsl_notice("%s: refusing zone with invalid origin '%s'\n",
								__func__, z.origin);
						lws_auth_dns_free_zone(&z);
						if (buf) free(buf);
						close(fpin);
						return;
					}

					int serial_is_newer = 1;

					/* Remove old versions from memory cache */
					lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->zones)) {
						struct auth_dns_cache_entry *old = lws_container_of(d, struct auth_dns_cache_entry, list);
						if (!strncmp(old->filename, clean_origin, (size_t)col) && old->filename[col] == '_') {
							if ((int32_t)((uint32_t)serial - (uint32_t)old->serial) <= 0) {
								lwsl_notice("%s: Rejecting zone update for %s: serial %u is not newer than %u\n",
											__func__, clean_origin, (uint32_t)serial, (uint32_t)old->serial);
								serial_is_newer = 0;
								break;
							}
							/*
							 * G-290: an update of an operator's zone
							 * stays one; their file is left alone and
							 * is loaded again at the next start
							 */
							replaces_local |= old->is_local;
							auth_dns_ce_destroy(old);
						}
					} lws_end_foreach_dll_safe(d, d1);

					if (!serial_is_newer) {
						lws_auth_dns_free_zone(&z);
						if (buf) free(buf);
						close(fpin);
						return;
					}

					/*
					 * Enforce the cache limit on DHT-fetched zones,
					 * the operator's are never evicted for room
					 */
					while (!replaces_local && vhd->cached_zones &&
					       vhd->cached_zones >= vhd->cache_max_zones &&
					       !auth_dns_evict_oldest(vhd))
						;

					struct auth_dns_cache_entry *ce = malloc(sizeof(*ce));
					if (ce) {
						memset(ce, 0, sizeof(*ce));
						/* we use the filename field just as a domain label natively now */
						lws_snprintf(ce->filename, sizeof(ce->filename), "%s_%llu_%llu_%llu.zone", clean_origin,
							(unsigned long long)ttl_expiry, (unsigned long long)sig_expiry, (unsigned long long)serial);

						ce->serial = serial;
						ce->sig_expiry = sig_expiry;
						ce->ttl_expiry = ttl_expiry;

						/* Transfer zone struct ownership */
						memcpy(&ce->zone, &z, sizeof(z));
						memset(&z, 0, sizeof(z)); /* Prevent free_zone locally */

						/* Safely repoint all child elements to the new heap owner instead of the original stack address */
						lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&ce->zone.rrset_list)) {
							struct auth_dns_rrset *rs = lws_container_of(d, struct auth_dns_rrset, list);
							d->owner = &ce->zone.rrset_list;
							lws_start_foreach_dll(struct lws_dll2 *, d2, lws_dll2_get_head(&rs->rr_list)) {
								d2->owner = &rs->rr_list;
							} lws_end_foreach_dll(d2);
						} lws_end_foreach_dll(d);

						ce->is_local = replaces_local;
						if (auth_dns_ce_add(vhd, ce)) {
							lws_auth_dns_free_zone(&ce->zone);
							free(ce);
							if (buf)
								free(buf);
							close(fpin);
							return;
						}

						lwsl_info("Loaded DHT payload %s from %s natively (serial %llu, ttl_exp %llu, sig_exp %llu)\n",
							ce->zone.origin, payload_path, (unsigned long long)ce->serial,
							(unsigned long long)ce->ttl_expiry, (unsigned long long)ce->sig_expiry);

						if (vhd->dht_ops && vhd->dht_ops->subscribe_zone) {
							vhd->dht_ops->subscribe_zone(vhd->vhost, ce->zone.origin);
							lws_sul_schedule(vhd->context, 0, &ce->sul_subscribe,
									 auth_dns_sul_subscribe_cb, 45 * 60 * LWS_US_PER_SEC);
						}
					} else {
						lws_auth_dns_free_zone(&z);
					}
				}

				if (buf) free(buf);
			} else if (buf) {
				free(buf);
			}
		}
		close(fpin);
	} else {
		lwsl_err("%s: Failed to read validated payload at %s\n", __func__, payload_path);
	}
}

/*
 * lws-dht-dnssec tells us of each zone it verifies and stores, so we serve
 * it.  The protocols on a vhost start in no fixed order, and if it isn't
 * started when we are, we must register when it is: before, the
 * registration was just lost, and we went on serving what we loaded at
 * startup, eg, never the challenge zones ACME was waiting for.
 */

#define AUTH_DNS_DHT_REG_US	(100 * LWS_US_PER_MS)
#define AUTH_DNS_DHT_REG_TRIES	100

static void
auth_dns_dht_reg_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__auth_dns *vhd = lws_container_of(sul,
			struct per_vhost_data__auth_dns, sul_dht_reg);

	if (!vhd->dht_ops->register_auth_cb(vhd->vhost, auth_dns_local_zone_cb,
					    vhd)) {
		if (vhd->dht_reg_tries)
			lwsl_vhost_notice(vhd->vhost, "registered for zones "
					  "from lws-dht-dnssec, once it "
					  "started");
		return;
	}

	if (++vhd->dht_reg_tries == AUTH_DNS_DHT_REG_TRIES) {
		lwsl_vhost_err(vhd->vhost, "lws-dht-dnssec never started on "
			       "this vhost: zones verified from the DHT won't "
			       "be served here, give it its pvos on the same "
			       "vhost as us");
		return;
	}

	lws_sul_schedule(vhd->context, 0, &vhd->sul_dht_reg,
			 auth_dns_dht_reg_cb, AUTH_DNS_DHT_REG_US);
}

/*
 * Take one pending query off the vhd queue, cancelling its timeout and
 * keeping vhd->pending_unique_domains in step.  Every free of a
 * struct pending_dns_query goes through here.  Returns nonzero if other
 * queries for the same domain are still waiting.
 */

static int
pending_query_detach(struct pending_dns_query *q)
{
	struct per_vhost_data__auth_dns *vhd = q->vhd;
	int others = 0;

	lws_sul_cancel(&q->sul_timeout);
	lws_dll2_remove(&q->list);

	if (!vhd)
		return 1;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->pending_queries)) {
		struct pending_dns_query *q2 = lws_container_of(d,
					struct pending_dns_query, list);

		if (!strcmp(q2->domain, q->domain)) {
			others = 1;
			break;
		}
	} lws_end_foreach_dll(d);

	if (!others && vhd->pending_unique_domains)
		vhd->pending_unique_domains--;

	return others;
}

/* add the tokens due since the bucket was last refilled, up to burst */

static void
auth_dns_fetch_bucket_refill(struct auth_dns_fetch_bucket *b, lws_usec_t now,
			     unsigned int burst, lws_usec_t interval)
{
	lws_usec_t n;

	if (!b->refilled) {
		b->tokens = burst;
		b->refilled = now;

		return;
	}

	n = (now - b->refilled) / interval;
	if (n <= 0)
		return;

	if (n >= burst || b->tokens + (unsigned int)n >= burst)
		b->tokens = burst;
	else
		b->tokens += (unsigned int)n;
	b->refilled += n * interval;
}

/*
 * The fetch bucket of the source host keyed key in the table owner, created
 * if we don't track it yet, recycling the least recently seen one when the
 * table is full.  NULL if there is no memory for it.
 */

static struct auth_dns_fetch_host *
auth_dns_fetch_host(lws_dll2_owner_t *owner, const char *key)
{
	struct auth_dns_fetch_host *h = NULL;

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(owner)) {
		struct auth_dns_fetch_host *f = lws_container_of(d,
					struct auth_dns_fetch_host, list);

		if (!strcmp(f->key, key)) {
			h = f;
			break;
		}
	} lws_end_foreach_dll(d);

	if (h) {
		lws_dll2_remove(&h->list);
		lws_dll2_add_head(&h->list, owner);

		return h;
	}

	if (owner->count >= LWS_AUTH_DNS_DHT_FETCH_HOSTS) {
		h = lws_container_of(lws_dll2_get_tail(owner),
				     struct auth_dns_fetch_host, list);
		lws_dll2_remove(&h->list);
	} else {
		h = malloc(sizeof(*h));
		if (!h)
			return NULL;
	}

	memset(h, 0, sizeof(*h));
	lws_strncpy(h->key, key, sizeof(h->key));
	lws_dll2_add_head(&h->list, owner);

	return h;
}

static void
auth_dns_fetch_hosts_destroy(lws_dll2_owner_t *owner)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(owner)) {
		struct auth_dns_fetch_host *h = lws_container_of(d,
					struct auth_dns_fetch_host, list);

		lws_dll2_remove(&h->list);
		free(h);
	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * The key a query's source host is accounted under, for its fetch tokens and
 * its share of the waiting queries.  A TCP source is keyed by
 * lws_get_peer_host_key(), the connection's real peer (proxy-aware); a UDP
 * one by the host its datagram claims.  Either way an IPv6 /64 is one host.
 */

static void
auth_dns_src_key(struct lws *wsi, int is_tcp, char *key, size_t len)
{
	const struct lws_udp *udp;

	if (is_tcp) {
		lws_get_peer_host_key(wsi, key, len);
		return;
	}

	udp = lws_get_udp(wsi);
	if (udp)
		lws_sa46_host_key(&udp->sa46, key, len);
	else
		lws_strncpy(key, LWS_HOST_KEY_UNKNOWN, len);
}

/*
 * May a query from wsi, whose source host is keyed key (auth_dns_src_key()),
 * start another DHT zone fetch now?  It needs a token from its source host's
 * bucket and from the vhost's, and takes both if so.  Nonzero if it may.
 *
 * A datagram's source is only what it claims, so a forger can spend the
 * budget of the address it forges, or spread itself over many: the vhost's
 * bucket is what bounds the latter.  But from one address it only takes that
 * address' share, and other sources' queries still start their fetches.
 *
 * G-571: and however many addresses it forges, it can't take the vhost's
 * last LWS_AUTH_DNS_DHT_FETCH_TCP_RESERVE tokens: only a TCP query, whose
 * source is proven, may.  TCP sources' buckets are in a table of their own,
 * so UDP queries forged as one's address neither spend its bucket nor
 * recycle it.
 */

static int
auth_dns_dht_fetch_token(struct per_vhost_data__auth_dns *vhd, int is_tcp,
			 const char *key)
{
	lws_usec_t now = lws_now_usecs();
	struct auth_dns_fetch_host *h;

	auth_dns_fetch_bucket_refill(&vhd->dht_fetch, now,
				     LWS_AUTH_DNS_DHT_FETCH_BURST,
				     LWS_AUTH_DNS_DHT_FETCH_REFILL_US);
	if (vhd->dht_fetch.tokens <=
			(is_tcp ? 0u : LWS_AUTH_DNS_DHT_FETCH_TCP_RESERVE))
		return 0;

	h = auth_dns_fetch_host(is_tcp ? &vhd->dht_fetch_hosts_tcp :
					 &vhd->dht_fetch_hosts, key);
	if (!h)
		return 0;

	auth_dns_fetch_bucket_refill(&h->b, now,
				     LWS_AUTH_DNS_DHT_FETCH_HOST_BURST,
				     LWS_AUTH_DNS_DHT_FETCH_HOST_REFILL_US);
	if (!h->b.tokens)
		return 0;

	h->b.tokens--;
	vhd->dht_fetch.tokens--;

	return 1;
}

static void
auth_dns_fetch_cb(void *opaque, const char *domain, int status)
{
	struct per_vhost_data__auth_dns *vhd = (struct per_vhost_data__auth_dns *)opaque;

	/*
	 * Refused, or dropped as the dht-dnssec vhost goes away (when ours may
	 * be going too): the waiting queries keep their own timeouts
	 */
	if (status == LWS_DHT_DNSSEC_FETCH_ABORTED)
		return;

	if (status == 1) {
		/* Search latest file via dir callback?
		 * Actually, auth_dns_local_zone_cb is already called and creates the file.
		 * So no need to call auth_dns_dir_cb here, it would be redundant.
		 */
	}

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->pending_queries)) {
		struct pending_dns_query *q = lws_container_of(d, struct pending_dns_query, list);
		if (!strcmp(q->domain, domain)) {
			pending_query_detach(q);

			if (q->wsi) {
				const struct lws_protocols *prot = lws_get_protocol(q->wsi);
				if (prot && prot->callback) {
					/* Replay the query with the newly loaded zone or same old zone */
					prot->callback(q->wsi, LWS_CALLBACK_USER,
						lws_wsi_user(q->wsi), q, 0);
				}
			}
			free(q);
		}
	} lws_end_foreach_dll_safe(d, d1);
}

static void
dnsbl_cache_expire_cb(lws_sorted_usec_list_t *sul)
{
	struct dnsbl_cache_entry *c = lws_container_of(sul, struct dnsbl_cache_entry, sul_expire);
	lwsl_info("%s: expired %s\n", __func__, c->target);
	lws_dll2_remove(&c->list);
	free(c);
}

static void
dnsbl_cache_add(struct per_vhost_data__auth_dns *vhd, const char *target, int is_blacklisted)
{
	struct dnsbl_cache_entry *c;

	/* Search if already exists */
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->dnsbl_cache)) {
		c = lws_container_of(d, struct dnsbl_cache_entry, list);
		if (!strcmp(c->target, target)) {
			c->is_blacklisted = is_blacklisted;
			lws_sul_schedule(vhd->context, 0, &c->sul_expire, dnsbl_cache_expire_cb, 5 * 60 * LWS_US_PER_SEC);
			return;
		}
	} lws_end_foreach_dll(d);

	/* Limit cache size */
	if (lws_dll2_count(&vhd->dnsbl_cache) > 1024) {
		c = lws_container_of(lws_dll2_get_tail(&vhd->dnsbl_cache), struct dnsbl_cache_entry, list);
		lws_sul_cancel(&c->sul_expire);
		lws_dll2_remove(&c->list);
		free(c);
	}

	c = malloc(sizeof(*c));
	if (!c) return;
	memset(c, 0, sizeof(*c));
	lws_strncpy(c->target, target, sizeof(c->target));
	c->is_blacklisted = is_blacklisted;
	lws_dll2_add_head(&c->list, &vhd->dnsbl_cache);
	lws_sul_schedule(vhd->context, 0, &c->sul_expire, dnsbl_cache_expire_cb, 5 * 60 * LWS_US_PER_SEC);

	lwsl_info("%s: caching %s (blacklisted=%d)\n", __func__, target, is_blacklisted);
}

static int
dnsbl_cache_lookup(struct per_vhost_data__auth_dns *vhd, const char *target, int *is_blacklisted)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->dnsbl_cache)) {
		struct dnsbl_cache_entry *c = lws_container_of(d, struct dnsbl_cache_entry, list);
		if (!strcmp(c->target, target)) {
			*is_blacklisted = c->is_blacklisted;
			return 1; /* Found */
		}
	} lws_end_foreach_dll(d);
	return 0; /* Not found */
}

static void
auth_dns_evict_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__auth_dns *vhd = lws_container_of(sul, struct per_vhost_data__auth_dns, sul_evict);
	time_t now = time(NULL);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->zones)) {
		struct auth_dns_cache_entry *ce = lws_container_of(d, struct auth_dns_cache_entry, list);
		if ((ce->ttl_expiry && now >= ce->ttl_expiry) ||
		    (ce->sig_expiry && now >= ce->sig_expiry)) {
			/* G-290: memory only, the zone dir is the operator's */
			lwsl_notice("%s: evicting expired zone %s\n", __func__,
				    ce->filename);
			auth_dns_ce_destroy(ce);
		}
	} lws_end_foreach_dll_safe(d, d1);

	lws_sul_schedule(vhd->context, 0, &vhd->sul_evict, auth_dns_evict_cb, 5 * 60 * LWS_US_PER_SEC);
}

static int
callback_auth_dns(struct lws *wsi, enum lws_callback_reasons reason, void *user,
		  void *in, size_t len);

static void
pending_query_timeout_cb(lws_sorted_usec_list_t *sul)
{
	struct pending_dns_query *q = lws_container_of(sul, struct pending_dns_query, sul_timeout);
	struct per_vhost_data__auth_dns *vhd = q->vhd;
	int others;

	lwsl_info("%s: timeout for query\n", __func__);

	others = pending_query_detach(q);

	if (q->wsi) {
		const struct lws_protocols *prot = lws_get_protocol(q->wsi);
		if (prot && prot->callback)
			prot->callback(q->wsi, LWS_CALLBACK_USER, lws_wsi_user(q->wsi), q, 0);
	}

	/*
	 * Nobody is waiting for the zone any more: give its fetch up now
	 * rather than leave it retrying for a minute holding a fetch slot and
	 * our vhd (G-224).  It completes as timed out, through
	 * auth_dns_fetch_cb(), which finds no query left to replay.  A later
	 * query for the domain starts a fresh fetch.
	 */
	if (!others && vhd && vhd->dht_ops && vhd->dht_ops->fetch_zone) {
		struct lws_dht_dnssec_fetch_zone_args args;

		memset(&args, 0, sizeof(args));
		args.vhost = vhd->vhost;
		args.domain = q->domain;
		args.cb = auth_dns_fetch_cb;
		args.opaque = vhd;
		args.is_fail = 1;
		vhd->dht_ops->fetch_zone(vhd->context, &args);
	}

	free(q);
}

static void
dnsbl_timeout_cb(lws_sorted_usec_list_t *sul)
{
	struct pending_dnsbl_query *q = lws_container_of(sul, struct pending_dnsbl_query, sul_timeout);
	lwsl_info("%s: dnsbl timeout for query\n", __func__);

	/*
	 * The resolver may still be holding in-flight lookups issued with q
	 * as their opaque... they must not be able to call back into freed
	 * heap if they complete later.  Cancelling before the replay also
	 * means lookups the replay re-issues get fresh resolver queries,
	 * instead of piggybacking onto these doomed ones.
	 */
	lws_async_dns_cancel_by_opaque(q->vhd->context, q);

	/*
	 * The replay decides from what the lists answered: listed by one that
	 * did is refused, and one that did not answer counts as clean
	 */
	if (q->wsi) {
		const struct lws_protocols *prot = lws_get_protocol(q->wsi);
		if (prot && prot->callback)
			prot->callback(q->wsi, LWS_CALLBACK_USER, lws_wsi_user(q->wsi), q, 0);
	}

	lws_dll2_remove(&q->list);
	free(q);
}

static struct lws *
dnsbl_query_cb(struct lws *wsi, const char *ads, const struct addrinfo *result, int n, void *opaque)
{
	struct pending_dnsbl_query *q = (struct pending_dnsbl_query *)opaque;
#if (_LWS_ENABLED_LOGS & (LLL_INFO | LLL_NOTICE))
	char pn[512];
#endif

	lwsl_info("%s: n=%d for ads=%s\n", __func__, n,
		  ads ? lws_json_purify(pn, ads, (int)sizeof(pn), NULL) : "null");

	q->pending_lookups--;

	/*
	 * ads is only NULL on the synchronous-failure path out of
	 * lws_async_dns_query(); there is nothing cacheable we can key it by
	 * then.
	 */
	if (n >= 0 && (n & ~LWS_ADNS_DNSSEC_VALID) == LADNS_RET_FOUND) {
		/* Found an A record on the DNSBL - it's blacklisted! */
		lwsl_notice("%s: DNSBL HIT for %s\n", __func__,
			    ads ? lws_json_purify(pn, ads, (int)sizeof(pn), NULL) :
				  "known target");
		dnsbl_cache_add(q->vhd, ads, 1);
		q->is_blacklisted = 1;
	} else if (ads && (n == LADNS_RET_NXDOMAIN || n == LADNS_RET_TIMEDOUT || n == LADNS_RET_FAILED)) {
		/* Clean or timeout */
		dnsbl_cache_add(q->vhd, ads, 0);
	}

	if (q->pending_lookups <= 0) {
		lws_sul_cancel(&q->sul_timeout);

		/*
		 * The lists have all answered: the replay refuses it if one
		 * listed anything it gives out, else sends it
		 */
		if (q->wsi) {
			const struct lws_protocols *prot = lws_get_protocol(q->wsi);
			if (prot && prot->callback)
				prot->callback(q->wsi, LWS_CALLBACK_USER, lws_wsi_user(q->wsi), q, 0);
		}

		/* any stragglers must not call back into freed q */
		lws_async_dns_cancel_by_opaque(q->vhd->context, q);

		lws_dll2_remove(&q->list);
		free(q);
	}

	if (result)
		lws_async_dns_freeaddrinfo(&result);

	return wsi ? wsi : LADNS_NO_WSI_BUT_OK;
}

/*
 * What the DNSBLs are asked about for one response: the qname, and every
 * name and address the response hands out, so a listed one is never given.
 * An address is asked about in the DNSBL form, its bytes (IPv4) or nibbles
 * (IPv6) reversed.
 */

#define LWS_AUTH_DNS_DNSBL_TARGETS	16

typedef struct auth_dns_dnsbl_targets {
	char	t[LWS_AUTH_DNS_DNSBL_TARGETS][256];
	int	count;
} auth_dns_dnsbl_targets_t;

static void
auth_dns_dnsbl_target_name(auth_dns_dnsbl_targets_t *tg, const char *name)
{
	if (tg->count < LWS_AUTH_DNS_DNSBL_TARGETS)
		lws_strncpy(tg->t[tg->count++], name, sizeof(tg->t[0]));
}

/* the addresses an A or AAAA RRset gives out */

static void
auth_dns_dnsbl_target_rrset(auth_dns_dnsbl_targets_t *tg,
			    const struct auth_dns_rrset *rs)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&rs->rr_list)) {
		const struct auth_dns_rr *rr = lws_container_of(d,
					struct auth_dns_rr, list);
		const uint8_t *ip = rr->wire_rdata;
		char *out;
		int j, pos = 0;

		if (tg->count >= LWS_AUTH_DNS_DNSBL_TARGETS)
			break;

		if (rs->type == 1 && rr->wire_rdata_len == 4)
			lws_snprintf(tg->t[tg->count++], sizeof(tg->t[0]),
				     "%d.%d.%d.%d", ip[3], ip[2], ip[1], ip[0]);
		else if (rs->type == 28 && rr->wire_rdata_len == 16) {
			out = tg->t[tg->count++];
			for (j = 15; j >= 0; j--)
				pos += lws_snprintf(out + pos,
						    sizeof(tg->t[0]) - (size_t)pos,
						    "%x.%x.", ip[j] & 0x0f,
						    ip[j] >> 4);
			out[pos - 1] = '\0'; /* strip last dot */
		}
	} lws_end_foreach_dll(d);
}

/*
 * What a referral at cut gives out: the name servers' names, and the
 * addresses the zone has for them, found as auth_dns_referral() finds them
 */

static void
auth_dns_dnsbl_target_referral(auth_dns_dnsbl_targets_t *tg,
			       const struct auth_dns_zone_index *idx,
			       const struct auth_dns_rrset *cut)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&cut->rr_list)) {
		const struct auth_dns_rr *ns = lws_container_of(d,
					struct auth_dns_rr, list);
		char target[256];
		size_t i;
		int tl;

		if (!ns->wire_rdata)
			continue;

		tl = auth_dns_wire_to_name(ns->wire_rdata, ns->wire_rdata_len,
					   target, sizeof(target));
		if (tl < 0)
			continue;

		auth_dns_dnsbl_target_name(tg, target);

		for (i = auth_dns_zone_index_find(idx, target, (size_t)tl);
		     i < idx->count &&
		     !auth_dns_owner_name_cmp(idx->o[i].rs->name,
					      idx->o[i].nl, target,
					      (size_t)tl); i++)
			if (idx->o[i].rs->type == 1 ||
			    idx->o[i].rs->type == 28)
				auth_dns_dnsbl_target_rrset(tg, idx->o[i].rs);
	} lws_end_foreach_dll(d);
}

/*
 * What the DNSBLs said about target, as dnsbl_query_cb() cached it, by the
 * name it was looked up as.  Listed by any one is enough; clean needs every
 * list's answer.  Returns 1 if that decides it, setting *listed, else 0.
 */

static int
auth_dns_dnsbl_cached(struct per_vhost_data__auth_dns *vhd, const char *target,
		      int *listed)
{
	int b, all = 1, isbl;
	char lookup[512];

	*listed = 0;

	for (b = 0; b < vhd->dnsbl_count; b++) {
		lws_snprintf(lookup, sizeof(lookup), "%s.%s", target,
			     vhd->dnsbl[b]);
		if (!dnsbl_cache_lookup(vhd, lookup, &isbl))
			all = 0;
		else if (isbl) {
			*listed = 1;
			return 1;
		}
	}

	return all;
}

enum {
	AUTH_DNS_DNSBL_PASS,	/* nothing listed: send the response */
	AUTH_DNS_DNSBL_REFUSE,	/* something listed, or no room to find out */
	AUTH_DNS_DNSBL_HELD,	/* waiting on lookups, or dropped */
};

/*
 * Every response that gives out names or addresses comes here first, a
 * direct answer or a referral, first time or replayed after a DHT fetch.
 * What the DNSBLs have not answered for yet is looked up, and the query
 * parked to be replayed when they have, or have had long enough.  The replay
 * comes here \p decided: anything listed is refused, and what is still not
 * answered is taken as clean.
 *
 * \p delayed_q is the parked query being replayed, or NULL for one off the
 * wire, whose \p len bytes at \p pkt (\p req_len over TCP) are the query.
 */

static int
auth_dns_dnsbl_gate(struct per_vhost_data__auth_dns *vhd, struct lws *wsi,
		    const struct pending_dns_query *delayed_q, int is_tcp,
		    const uint8_t *pkt, size_t pkt_len, const char *qname,
		    const auth_dns_dnsbl_targets_t *tg, const char *peer_ip,
		    int decided)
{
	struct pending_dnsbl_query *q;
	int i, b, listed, missing = 0;

	for (i = 0; i < tg->count; i++) {
		if (!auth_dns_dnsbl_cached(vhd, tg->t[i], &listed))
			missing = 1;
		else if (listed) {
			lwsl_notice("%s: response gives out a listed name or "
				    "address, refusing\n", __func__);
			return AUTH_DNS_DNSBL_REFUSE;
		}
	}

	/* a list that has not answered by the time it was replayed is clean */
	if (!missing || decided)
		return AUTH_DNS_DNSBL_PASS;

	/*
	 * C-244: the DNSBL cache is only populated when a lookup completes,
	 * so without these two guards every repeat of the same query inside
	 * the 5s window allocated another ~1KB entry and issued another
	 * targets * dnsbls (up to 256) outbound lookups... ie, an
	 * unauthenticated, spoofable heap growth and query amplifier aimed at
	 * the configured DNSBL operators.
	 */

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->pending_dnsbl)) {
		struct pending_dnsbl_query *iq = lws_container_of(d,
					struct pending_dnsbl_query, list);

		if (!strcmp(iq->domain, qname)) {
			lwsl_info("%s: DNSBL lookups already in flight for "
				  "this name, dropping\n", __func__);
			return AUTH_DNS_DNSBL_HELD;
		}
	} lws_end_foreach_dll(d);

	if ((uint32_t)lws_dll2_count(&vhd->pending_dnsbl) >=
					LWS_AUTH_DNS_MAX_PENDING_DNSBL) {
		lwsl_notice("%s: dnsbl pending queue limit reached from %s\n",
			    __func__, peer_ip);
		return AUTH_DNS_DNSBL_REFUSE;
	}

	q = calloc(1, sizeof(*q));
	if (!q)
		return AUTH_DNS_DNSBL_REFUSE;

	q->wsi		= wsi;
	q->vhd		= vhd;
	q->is_tcp	= is_tcp;
	lws_strncpy(q->domain, qname, sizeof(q->domain));

	if (delayed_q) {
		/* the query and its asker are those of the parked query */
		q->sa46_peer	= delayed_q->sa46_peer;
		q->packet_len	= delayed_q->packet_len;
		memcpy(q->packet, delayed_q->packet, q->packet_len);
	} else {
		if (!is_tcp) {
			const struct lws_udp *udp = lws_get_udp(wsi);

			if (udp)
				q->sa46_peer = udp->sa46;
		}
		/* the replay uses this as the packet end */
		q->packet_len = pkt_len > sizeof(q->packet) ?
					sizeof(q->packet) : pkt_len;
		memcpy(q->packet, pkt, q->packet_len);
	}

	lws_dll2_add_tail(&q->list, &vhd->pending_dnsbl);
	lws_sul_schedule(vhd->context, 0, &q->sul_timeout, dnsbl_timeout_cb,
			 5 * LWS_US_PER_SEC);

	lwsl_info("%s: holding query for DNSBL lookups (%d targets)\n",
		  __func__, tg->count);

	/*
	 * Held at one while we issue them: the cb accounts for each lookup on
	 * every outcome, including failing synchronously, so q can't go away
	 * underneath us
	 */
	q->pending_lookups = 1;

	for (i = 0; i < tg->count; i++)
		for (b = 0; b < vhd->dnsbl_count; b++) {
			char lookup[512];
			int isbl;

			lws_snprintf(lookup, sizeof(lookup), "%s.%s", tg->t[i],
				     vhd->dnsbl[b]);
			if (dnsbl_cache_lookup(vhd, lookup, &isbl))
				continue;

			q->pending_lookups++;
			lws_async_dns_query(vhd->context, 0, lookup,
					    LWS_ADNS_RECORD_A, dnsbl_query_cb,
					    NULL, q, NULL);
		}

	if (--q->pending_lookups)
		return AUTH_DNS_DNSBL_HELD; /* the cb replays it when done */

	/* every lookup completed synchronously: they decided it already */

	lws_sul_cancel(&q->sul_timeout);
	listed = q->is_blacklisted;
	lws_dll2_remove(&q->list);
	free(q);

	return listed ? AUTH_DNS_DNSBL_REFUSE : AUTH_DNS_DNSBL_PASS;
}

static int
callback_auth_dns(struct lws *wsi, enum lws_callback_reasons reason, void *user,
		  void *in, size_t len)
{
	struct per_session_data__auth_dns *pss =
			(struct per_session_data__auth_dns *)user;
	struct per_vhost_data__auth_dns *vhd =
			(struct per_vhost_data__auth_dns *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi),
					lws_get_protocol(wsi));

	(void)pss;

	switch (reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		if (!in)
			return 0;

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi),
				sizeof(struct per_vhost_data__auth_dns));
		if (!vhd)
			return 0;
		vhd->context = lws_get_context(wsi);
		vhd->protocol = lws_get_protocol(wsi);
		vhd->vhost = lws_get_vhost(wsi);
		vhd->dht_max_pending = 128;
		vhd->cache_max_zones = 1000;
		vhd->rrl_rate = LWS_AUTH_DNS_RRL_DEF_RATE;
		vhd->rrl_slip = LWS_AUTH_DNS_RRL_DEF_SLIP;
		vhd->rrl_table = LWS_AUTH_DNS_RRL_DEF_TABLE;
		vhd->rrl_v4_prefix = LWS_AUTH_DNS_RRL_DEF_V4_PREFIX;
		vhd->rrl_v6_prefix = LWS_AUTH_DNS_RRL_DEF_V6_PREFIX;

		{
			const struct lws_protocol_vhost_options *pvo =
				(const struct lws_protocol_vhost_options *)in;

			lwsl_notice("%s: INIT pvo is %p\n", __func__, pvo);
			while (pvo) {
				lwsl_notice("%s: pvo name '%s', value '%s'\n", __func__, pvo->name, pvo->value);
				if (!strcmp(pvo->name, "zone-dir")) {
					lws_strncpy(vhd->zone_dir, pvo->value,
							sizeof(vhd->zone_dir));
				} else if (!strcmp(pvo->name, "dht-max-pending")) {
					vhd->dht_max_pending = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "cache-max-zones")) {
					vhd->cache_max_zones = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "rrl-responses-per-second")) {
					vhd->rrl_rate = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "rrl-burst")) {
					vhd->rrl_burst = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "rrl-slip")) {
					vhd->rrl_slip = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "rrl-table-size")) {
					vhd->rrl_table = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "rrl-ipv4-prefix")) {
					vhd->rrl_v4_prefix = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "rrl-ipv6-prefix")) {
					vhd->rrl_v6_prefix = (uint32_t)atoi(pvo->value);
				} else if (!strcmp(pvo->name, "dnsbl")) {
					lws_strncpy(vhd->dnsbl_list, pvo->value, sizeof(vhd->dnsbl_list));
					char *p = vhd->dnsbl_list;
					vhd->has_dnsbl = 1;
					vhd->dnsbl_count = 0;
					while (p && *p && vhd->dnsbl_count < 16) {
						vhd->dnsbl[vhd->dnsbl_count++] = p;
						p = (char *)strchr(p, ',');
						if (p) {
							*p++ = '\0';
							while (*p == ' ') p++; /* Skip leading spaces */
						}
					}
					lwsl_vhost_info(vhd->vhost, "%s: Parsed %d DNSBL domains", __func__, vhd->dnsbl_count);
				}
				pvo = pvo->next;
			}

			/*
			 * G-689: the domains only TCP queries may have
			 * waiting, at least one if UDP's may be any
			 */
			vhd->dht_tcp_reserve =
				LWS_AUTH_DNS_TCP_RESERVE(vhd->dht_max_pending);
			if (!vhd->dht_tcp_reserve && vhd->dht_max_pending > 1)
				vhd->dht_tcp_reserve = 1;

			/*
			 * F-055: there is no default zone dir.  A missing
			 * "zone-dir" pvo used to default to shared
			 * /tmp/lws-auth-dns, where any local user could
			 * pre-create the directory and have their zone
			 * files served as authoritative (and victim zone
			 * files unlinked); the protocol now refuses to
			 * start instead.
			 */
			if (vhd->zone_dir[0] == '\0') {
				lwsl_vhost_err(vhd->vhost, "%s: the \"zone-dir\" pvo is "
						"required, refusing to start",
						__func__);
				return -1;
			}

			/*
			 * F-055: fail closed on a zone dir that is not
			 * exclusively controlled by the service uid: it
			 * must already exist, be a real directory (not a
			 * symlink), belong to our effective uid and not be
			 * group- or world-writable.  Otherwise the dir scan
			 * would load files other local users control.

			 */
			{
				struct stat st;
				int dfd = open(vhd->zone_dir,
					       O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

				if (dfd < 0) {
					lwsl_vhost_err(vhd->vhost,
						"%s: zone dir %s cannot be opened "
						"(errno %d), refusing to start",
						__func__, vhd->zone_dir, errno);
					return -1;
				}

				if (fstat(dfd, &st) < 0 || !S_ISDIR(st.st_mode) ||
				    st.st_uid != geteuid() ||
				    (st.st_mode & (S_IWGRP | S_IWOTH))) {
					lwsl_vhost_err(vhd->vhost,
						"%s: zone dir %s is not a service-owned, "
						"non-group/world-writable directory, "
						"refusing to start",
						__func__, vhd->zone_dir);
					close(dfd);
					return -1;
				}
				close(dfd);
			}

			/*
			 * G-289: the rate limiting settings must make sense,
			 * an operator typo must not quietly turn it off
			 */
			if (vhd->rrl_rate > LWS_AUTH_DNS_RRL_MAX_RATE ||
			    vhd->rrl_burst > LWS_AUTH_DNS_RRL_MAX_RATE ||
			    vhd->rrl_slip > 100 ||
			    vhd->rrl_table < 1 ||
			    vhd->rrl_table > LWS_AUTH_DNS_RRL_MAX_TABLE ||
			    vhd->rrl_v4_prefix < 8 || vhd->rrl_v4_prefix > 32 ||
			    vhd->rrl_v6_prefix < 16 || vhd->rrl_v6_prefix > 128) {
				lwsl_vhost_err(vhd->vhost, "%s: an rrl-* pvo is out "
						"of range, refusing to start",
						__func__);
				return -1;
			}

			if (vhd->rrl_rate) {
				if (!vhd->rrl_burst)
					vhd->rrl_burst = 2 * vhd->rrl_rate;

				vhd->rrl_buckets = 16;
				while (vhd->rrl_buckets < vhd->rrl_table / 4)
					vhd->rrl_buckets <<= 1;

				vhd->rrl_hash = calloc(vhd->rrl_buckets,
						       sizeof(*vhd->rrl_hash));
				if (!vhd->rrl_hash) {
					lwsl_vhost_err(vhd->vhost, "%s: OOM",
						       __func__);
					return -1;
				}

				/* best-effort: the seed only spreads buckets */
				lws_get_random(vhd->context, &vhd->rrl_seed,
					       sizeof(vhd->rrl_seed));
			} else
				lwsl_vhost_warn(vhd->vhost, "%s: UDP response "
						"rate limiting is disabled",
						__func__);
		}

		{
			/* Retrieve operations from dht-dnssec plugin if present BEFORE scanning the directory */
			const struct lws_protocols *prot = lws_vhost_name_to_protocol(vhd->vhost, "lws-dht-dnssec");
			if (prot && prot->user) {
				vhd->dht_ops = (const struct lws_dht_dnssec_ops *)prot->user;
				lwsl_notice("%s: Successfully linked with lws-dht-dnssec operations at %p\n", __func__, vhd->dht_ops);
				if (vhd->dht_ops->register_auth_cb)
					auth_dns_dht_reg_cb(&vhd->sul_dht_reg);
			} else {
				lwsl_notice("%s: lws-dht-dnssec not found or ops missing (prot=%p, user=%p)\n", __func__, prot, prot ? prot->user : NULL);
			}
		}

		/* read zone files to identify domains we are authoritative for */
		if (vhd->zone_dir[0] != '\0') {
			lwsl_notice("%s: scanning directory %s (local disk mode)\n", __func__, vhd->zone_dir);
			/* the cb never stops the scan, so nothing to check */
			lws_dir(vhd->zone_dir, vhd, auth_dns_dir_cb);
		}

		{
			int vport = lws_get_vhost_listen_port(vhd->vhost);
			if (vport > 0) {
				struct lws *wsi_v4 = NULL, *wsi_v6 = NULL;

				/*
				 * In an IPv6-only build, "0.0.0.0" can only become
				 * a v4-mapped bind on an AF_INET6 socket, and the
				 * "::" listener below is dual-stack there anyway, so
				 * it already hears v4 peers.  Binding both doesn't
				 * work everywhere: BSDs and macOS refuse the second
				 * with EADDRINUSE, leaving nothing listening on v6.
				 */
#if defined(LWS_WITH_IPV4)
				wsi_v4 = lws_create_adopt_udp(vhd->vhost, "0.0.0.0", vport, LWS_CAUDP_BIND,
							  vhd->protocol->name, NULL, NULL, NULL,
							  NULL, "auth-dns-v4");
				if (!wsi_v4) {
					lwsl_vhost_err(vhd->vhost, "%s: unable to bind to ipv4 udp port %d",
						       __func__, vport);
				} else {
					lwsl_vhost_notice(vhd->vhost, "%s: bound to ipv4 udp port %d",
							  __func__, vport);
				}
#endif

#if defined(LWS_WITH_IPV6)
				wsi_v6 = lws_create_adopt_udp(vhd->vhost, "::", vport, LWS_CAUDP_BIND,
							  vhd->protocol->name, NULL, NULL, NULL,
							  NULL, "auth-dns-v6");
				if (!wsi_v6) {
					lwsl_vhost_err(vhd->vhost, "%s: unable to bind to ipv6 udp port %d",
						       __func__, vport);
				} else {
					lwsl_vhost_notice(vhd->vhost, "%s: bound to ipv6 udp port %d",
							  __func__, vport);
				}
#endif
				if (!wsi_v4 && !wsi_v6)
					lwsl_vhost_err(vhd->vhost, "%s: completely failed to bind DNS listeners", __func__);
			}
		}

		lws_sul_schedule(vhd->context, 0, &vhd->sul_evict, auth_dns_evict_cb, 5 * 60 * LWS_US_PER_SEC);
		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (!vhd)
			break;
		{
			lws_sul_cancel(&vhd->sul_evict);
			lws_sul_cancel(&vhd->sul_dht_reg);
		auth_dns_rrl_destroy(vhd);
		auth_dns_fetch_hosts_destroy(&vhd->dht_fetch_hosts);
		auth_dns_fetch_hosts_destroy(&vhd->dht_fetch_hosts_tcp);

			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->zones)) {
				struct auth_dns_cache_entry *ce = lws_container_of(d, struct auth_dns_cache_entry, list);
				auth_dns_ce_destroy(ce);
			} lws_end_foreach_dll_safe(d, d1);


			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->pending_queries)) {
				struct pending_dns_query *q = lws_container_of(d, struct pending_dns_query, list);
				/*
				 * C-241: the 5s replay timeout is a live node
				 * in the pt sul list until it is cancelled;
				 * freeing without cancelling left it pointing
				 * into freed heap, and on a vhost destroy
				 * (eg, lwsws config reload) the context
				 * outlives it and services it.
				 */
				lws_sul_cancel(&q->sul_timeout);
				lws_dll2_remove(&q->list);
				free(q);
			} lws_end_foreach_dll_safe(d, d1);

			/*
			 * Every zone fetch we started for a query still
			 * waiting holds vhd as its opaque (those whose last
			 * query timed out were given up then): take them all
			 * back, so none can complete into vhd after it is
			 * freed (G-220)
			 */
			if (vhd->dht_ops && vhd->dht_ops->fetch_zone) {
				struct lws_dht_dnssec_fetch_zone_args args;

				memset(&args, 0, sizeof(args));
				args.vhost = vhd->vhost;
				args.opaque = vhd;
				args.is_cancel = 1;
				vhd->dht_ops->fetch_zone(vhd->context, &args);
			}

			vhd->pending_unique_domains = 0;

			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->pending_dnsbl)) {
				struct pending_dnsbl_query *q = lws_container_of(d, struct pending_dnsbl_query, list);
				lws_sul_cancel(&q->sul_timeout);
				/* in-flight resolver lookups hold q as opaque */
				lws_async_dns_cancel_by_opaque(vhd->context, q);
				lws_dll2_remove(&q->list);
				free(q);
			} lws_end_foreach_dll_safe(d, d1);

			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->dnsbl_cache)) {
				struct dnsbl_cache_entry *c = lws_container_of(d, struct dnsbl_cache_entry, list);
				lws_sul_cancel(&c->sul_expire);
				lws_dll2_remove(&c->list);
				free(c);
			} lws_end_foreach_dll_safe(d, d1);
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
		if (vhd) {
			/*
			 * C-242: whether the wsi being destroyed is the
			 * accepted TCP connection or the adopted UDP
			 * listener has no bearing on whether a suspended
			 * query is holding a pointer to it; the "&&
			 * q->is_tcp" that used to be here left every
			 * UDP-originated entry with a dangling q->wsi that
			 * the 5s timeout then called back through.
			 */
			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->pending_queries)) {
				struct pending_dns_query *q = lws_container_of(d, struct pending_dns_query, list);
				if (q->wsi == wsi)
					q->wsi = NULL;
			} lws_end_foreach_dll_safe(d, d1);

			/*
			 * Same for queries suspended on DNSBL lookups: the
			 * wsi is about to be destroyed, later completion /
			 * timeout must not deref it.
			 */
			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->pending_dnsbl)) {
				struct pending_dnsbl_query *q = lws_container_of(d, struct pending_dnsbl_query, list);
				if (q->wsi == wsi)
					q->wsi = NULL;
			} lws_end_foreach_dll_safe(d, d1);
		}
		break;

	case LWS_CALLBACK_USER:
	case LWS_CALLBACK_RAW_RX: {
		uint8_t *p = (uint8_t *)in;

		/*
		 * The vhost listener can still accept TCP conns when our
		 * protocol init failed (eg, F-055 zone dir policy refusal,
		 * which frees vhd); nothing can be served without it.
		 */
		if (!vhd)
			return -1;

		/*
		 * Every path into here has a wsi: RAW_RX is only issued
		 * for a live connection, and the delayed LWS_CALLBACK_USER
		 * re-entry is only made while q->wsi is still set.
		 */
		if (!wsi)
			return -1;

		uint8_t *end = p + len;
		int is_tcp = (lws_get_udp(wsi) == NULL);
		uint16_t req_len = 0;
		int qtype = 0, qclass = 0;
		char qname[256];
		int qname_len = 0;
		char peer_ip[64] = "unknown";
#if (_LWS_ENABLED_LOGS & LLL_INFO)
		char pn[512]; /* purified copy of a wire name, for logging */
#endif
		struct pending_dns_query *delayed_q = NULL;
		int dnsbl_check = vhd->has_dnsbl;

		if (reason == LWS_CALLBACK_USER) {
			/*
			 * Q-35: returning from either the DHT or the DNSBL
			 * lookup.  struct pending_dns_query and struct
			 * pending_dnsbl_query share an identical layout prefix
			 * (list, vhd, wsi, sa46_peer, is_tcp, domain, packet,
			 * packet_len) -- see lines 133/152 -- and below we read
			 * only those common-prefix fields, so a single cast is
			 * safe regardless of which struct the caller actually
			 * passed.  No type discrimination is needed here.
			 */
			struct pending_dns_query *pqdht = (struct pending_dns_query *)in;

			p = pqdht->packet;
			end = p + pqdht->packet_len;
			is_tcp = pqdht->is_tcp;
			req_len = (uint16_t)pqdht->packet_len;

			delayed_q = pqdht;
			lws_sa46_write_numeric_address(&delayed_q->sa46_peer, peer_ip, sizeof(peer_ip));

			/*
			 * A query the DNSBLs held is replayed while still on
			 * pending_dnsbl: they have decided it, so it is only
			 * checked against what they said, not asked about
			 * again (2).  One a DHT fetch held is replayed off its
			 * own list, and is checked like any other.
			 */
			if (dnsbl_check &&
			    lws_dll2_owner(&pqdht->list) == &vhd->pending_dnsbl)
				dnsbl_check = 2;
		} else {
			const struct lws_udp *udp = lws_get_udp(wsi);

			if (!is_tcp && udp)
				lws_sa46_write_numeric_address((lws_sockaddr46 *)&udp->sa46, peer_ip, sizeof(peer_ip));
			else
				lws_get_peer_simple(wsi, peer_ip, sizeof(peer_ip));

			if (is_tcp) {
				if ((size_t)pss->rx_len + len > sizeof(pss->rx_buf)) { lwsl_notice("tcp req too large (%d)\n", (int)len); return -1; }
				memcpy(pss->rx_buf + pss->rx_len, in, len);
				pss->rx_len += (int)len;
				if (pss->rx_len < 2) return 0;
				req_len = (uint16_t)((pss->rx_buf[0] << 8) | pss->rx_buf[1]);
				if (req_len > pss->rx_len - 2) { lwsl_notice("tcp req_len %d > avail %d\n", req_len, pss->rx_len - 2); return 0; }
				p = pss->rx_buf + 2;
				end = pss->rx_buf + 2 + req_len;
			}
		}

		lwsl_info("LWS_CALLBACK_RAW_RX len %ld, reason %d, is_tcp=%d, peer=%s\n", (long)len, reason, is_tcp, peer_ip);

		if (p + 12 > end) {
			if (reason == LWS_CALLBACK_RAW_RX) lwsl_notice("short header (len %d)\n", (int)len);
			goto done;
		}

		uint16_t id = (uint16_t)((p[0] << 8) | p[1]);
		uint16_t flags = (uint16_t)((p[2] << 8) | p[3]);
		uint16_t qdcount = (uint16_t)((p[4] << 8) | p[5]);
		uint16_t ancount = (uint16_t)((p[6] << 8) | p[7]);
		uint16_t nscount = (uint16_t)((p[8] << 8) | p[9]);
		uint16_t arcount = (uint16_t)((p[10] << 8) | p[11]);

		if (arcount > 32) { lwsl_notice("arcount too large (%d)\n", arcount); goto done; }

		lwsl_info("DNS id %04x flags %04x qdcount %d arcount %d (from %s)\n", id, flags, qdcount, arcount, peer_ip);

		if (flags & 0x8000) { lwsl_notice("not a query (flags %04x)\n", flags); goto done; }
		if (qdcount != 1) { lwsl_notice("qdcount != 1 (%d)\n", qdcount); goto done; }

		uint8_t *q = p + 12;
		qname[0] = '\0';
		int cycles = 0;
		while (q < end && *q) {
			if (++cycles > 128) { lwsl_notice("qname cycles %d\n", cycles); goto done; }
			int l = *q++;
			if (l & 0xc0) { lwsl_notice("compression ptr in query at qname pos %d\n", qname_len); goto done; }
			if (l > 63) { lwsl_notice("qname label > 63 bytes\n"); goto done; }
			if (q + l > end) { lwsl_notice("qname label exceeds buffer\n"); goto done; }
			if (qname_len + l + 2 > (int)sizeof(qname)) { lwsl_notice("qname too long for buffer\n"); goto done; }
			if (qname_len) qname[qname_len++] = '.';
			memcpy(qname + qname_len, q, (size_t)l);
			qname_len += l;
			qname[qname_len] = '\0';
			q += l;
		}
		if (q < end && !*q) q++;
		else { lwsl_notice("qname no null term (q %p end %p)\n", q, end); goto done; }

		for (int i = 0; qname[i]; i++)
			qname[i] = (char)tolower((unsigned char)qname[i]);

		if (q + 4 > end) { lwsl_notice("no qtype/qclass (q %p end %p)\n", q, end); goto done; }
		qtype = (q[0] << 8) | q[1];
		qclass = (q[2] << 8) | q[3];
		q += 4;

#if (_LWS_ENABLED_LOGS & LLL_INFO)
		lwsl_info("DNS qname '%s' type %d class %d\n",
			  lws_json_purify(pn, qname, (int)sizeof(pn), NULL),
			  qtype, qclass);
#endif

		int do_bit = 0, edns = 0;
		uint16_t udp_payload_size = 0;
		if (ancount == 0 && nscount == 0 && arcount > 0) {
			uint8_t *arq = q;
			int ar_c = arcount;
			while (ar_c > 0 && arq < end) {
				while (arq < end && *arq) {
					if ((*arq & 0xc0) == 0xc0) {
						arq += 2;
						break;
					} else {
						arq += *arq + 1;
					}
				}
				if (arq < end && *arq == 0) arq++;

				if (arq + 10 <= end) {
					uint16_t type = (uint16_t)((arq[0] << 8) | arq[1]);
					if (type == 41) { /* OPT */
						edns = 1;
						udp_payload_size = (uint16_t)((arq[2] << 8) | arq[3]);
						if (arq[6] & 0x80)
							do_bit = 1;
						break;
					}
					uint16_t rdlen = (uint16_t)((arq[8] << 8) | arq[9]);
					arq += 10 + rdlen;
				} else {
					break;
				}
				ar_c--;
			}
		}

		uint8_t *dbuf = pss->buf + LWS_PRE;
		uint8_t *rp = dbuf;
		size_t qsec_len = lws_ptr_diff_size_t(q, p + 12);
		size_t max_buf = sizeof(pss->buf) - LWS_PRE;

		/*
		 * G-289: UDP answers fit in what the querier can take, and
		 * never more than LWS_AUTH_DNS_UDP_MAX
		 */
		if (!is_tcp) {
			max_buf = LWS_AUTH_DNS_UDP_MIN;
			if (edns && udp_payload_size > max_buf)
				max_buf = udp_payload_size > LWS_AUTH_DNS_UDP_MAX ?
					LWS_AUTH_DNS_UDP_MAX : udp_payload_size;
		}
		if (is_tcp) rp += 2;

		rp[0] = (uint8_t)(id >> 8); rp[1] = (uint8_t)(id & 0xff);
		uint16_t rflags = 0x8400 | (flags & 0x0100);

		/*
		 * G-289: a UDP source is held to its prefix's response budget
		 * before anything is looked up for it.  A query replayed after
		 * a DHT fetch or DNSBL lookups was charged when it arrived.
		 */
		if (!is_tcp && reason == LWS_CALLBACK_RAW_RX) {
			const struct lws_udp *udp = lws_get_udp(wsi);

			switch (udp ? auth_dns_rrl(vhd, &udp->sa46) :
				      AUTH_DNS_RRL_DROP) {
			case AUTH_DNS_RRL_DROP:
				goto done;
			case AUTH_DNS_RRL_SLIP:
				rp = auth_dns_truncated(rp, dbuf, max_buf, rflags,
							p + 12, qsec_len, edns,
							do_bit);
				if (!rp)
					goto done;
				goto send_reply;
			default:
				break;
			}
		}

		struct auth_dns_cache_entry *matched_ce = NULL;
		struct auth_dns_rrset *found_rs = NULL, *cut = NULL;
		int matched_ol = -1;

		/*
		 * The zone answering is the closest enclosing one we have: if
		 * we also serve a zone delegated from another, the parent is
		 * not authoritative for the child's names
		 */

		lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->zones)) {
			struct auth_dns_cache_entry *ce = lws_container_of(d, struct auth_dns_cache_entry, list);
			int ql = (int)strlen(qname);
			int ol = (int)strlen(ce->zone.origin);
			if (ol > 0 && ce->zone.origin[ol - 1] == '.') ol--;
			if (ql >= ol && ol > matched_ol) {
				const char *tail = qname + ql - ol;
				if ((ql == ol || *(tail - 1) == '.') && !strncmp(tail, ce->zone.origin, (size_t)ol)) {
					matched_ce = ce; /* We have the zone */
					matched_ol = ol;
				}
			}
		} lws_end_foreach_dll(d);

		if (matched_ce) {
			int ql = (int)strlen(qname);

			/*
			 * At or below a zone cut, only the DS at the cut is
			 * ours to answer: everything else is referred
			 */
			cut = lws_auth_dns_zone_cut(&matched_ce->zone, qname);
			if (cut && qtype == 43 /* DS */) {
				int cnl = (int)strlen(cut->name);

				if (cnl > 0 && cut->name[cnl - 1] == '.')
					cnl--;
				if (cnl == ql && !strncmp(cut->name, qname, (size_t)ql))
					cut = NULL;
			}

			if (!cut)
				lws_start_foreach_dll(struct lws_dll2 *, cd, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
					struct auth_dns_rrset *rs = lws_container_of(cd, struct auth_dns_rrset, list);
					int rnl = (int)strlen(rs->name);
					if (rnl > 0 && rs->name[rnl - 1] == '.') rnl--;
					if (rnl == ql && !strncmp(rs->name, qname, (size_t)ql) && rs->type == qtype && rs->class_ == qclass) {
						found_rs = rs;
						break;
					}
				} lws_end_foreach_dll(cd);
		}

		if (matched_ce && reason == LWS_CALLBACK_RAW_RX) {
			/* MRU Promotion */
			lws_dll2_remove(&matched_ce->list);
			lws_dll2_add_head(&matched_ce->list, &vhd->zones);
#if (_LWS_ENABLED_LOGS & LLL_INFO)
			lwsl_info("'%s' %d from %s, %s serial %llu\n",
				lws_json_purify(pn, qname, (int)sizeof(pn), NULL),
				qtype, peer_ip, matched_ce->zone.origin,
				(unsigned long long)matched_ce->serial);
#endif
		}

		lwsl_info("found_rs? %p\n", found_rs);

		if (cut && dnsbl_check) {
			auth_dns_dnsbl_targets_t tg;

			tg.count = 0;
			auth_dns_dnsbl_target_name(&tg, qname);
			auth_dns_dnsbl_target_referral(&tg, &matched_ce->idx,
						       cut);

			switch (auth_dns_dnsbl_gate(vhd, wsi, delayed_q, is_tcp,
					p, is_tcp ? (size_t)req_len : len,
					qname, &tg, peer_ip,
					dnsbl_check == 2)) {
			case AUTH_DNS_DNSBL_REFUSE:
				goto send_refused;
			case AUTH_DNS_DNSBL_HELD:
				goto done;
			}
		}

		if (cut) {
			rp = auth_dns_referral(rp, dbuf, max_buf, flags, p + 12,
					       lws_ptr_diff_size_t(q, p + 12),
					       &matched_ce->zone,
					       &matched_ce->idx, cut, do_bit,
					       edns);

			if (!rp) {
				lwsl_notice("DNS: response too large for buffer\n");
				goto done;
			}
		} else if (!found_rs) {
			if (matched_ce) {
				/* We have the zone but the record doesn't exist. Send NXDOMAIN. */
				goto send_nxdomain;
			}
			if (vhd->dht_ops && vhd->dht_ops->fetch_zone && reason == LWS_CALLBACK_RAW_RX) {
				char base[256], src_key[LWS_HOST_KEY_LEN];
				lws_usec_t tnow = lws_now_usecs(),
					   deadline = tnow + LWS_AUTH_DNS_DHT_WAIT_US;
				uint32_t dom_cap = vhd->dht_max_pending,
					 q_cap = LWS_AUTH_DNS_MAX_PENDING_QUERIES;
				int limited = 0;

				extract_base_domain(qname, base, sizeof(base));
				auth_dns_src_key(wsi, is_tcp, src_key, sizeof(src_key));

				int is_already_fetching_globally = 0;
				int is_already_fetching_ip = 0;

				const char *ip_domains[16];
				int ip_domains_count = 0;
				int ip_total_queries = 0;

				/*
				 * C-239: one cheap pass.  The unique-domain
				 * total is kept incrementally on the vhd, and
				 * each entry carries the host key of its
				 * source so we do not work one out per queue
				 * entry per query.
				 */

				lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->pending_queries)) {
					struct pending_dns_query *q = lws_container_of(d, struct pending_dns_query, list);

					if (!strcmp(q->domain, base)) {
						is_already_fetching_globally = 1;
						/*
						 * G-689: a query joining a
						 * fetch waits no longer than
						 * the one that started it, so
						 * joining, which costs no
						 * fetch token, can't keep the
						 * domain pending
						 */
						deadline = q->deadline;
					}

					/*
					 * G-571: a TCP peer's queries are
					 * counted apart from UDP ones claiming
					 * the same address.  G-689: by host,
					 * keyed as for its fetch tokens
					 */
					if (q->is_tcp != is_tcp ||
					    strcmp(q->src_key, src_key))
						continue;

					ip_total_queries++;
					if (!strcmp(q->domain, base))
						is_already_fetching_ip = 1;

					if (ip_domains_count < 16) {
						int i, found = 0;

						for (i = 0; i < ip_domains_count; i++)
							if (!strcmp(ip_domains[i], q->domain)) {
								found = 1;
								break;
							}

						if (!found)
							ip_domains[ip_domains_count++] = q->domain;
					}
				} lws_end_foreach_dll(d);

				/*
				 * G-689: UDP queries may only fill the global
				 * caps up to TCP's reserve, as for the fetch
				 * tokens, so however many sources a flood is
				 * forged from, TCP queries still have room
				 */
				if (!is_tcp) {
					dom_cap -= vhd->dht_tcp_reserve;
					q_cap -= LWS_AUTH_DNS_TCP_RESERVE(q_cap);
				}

				if (!is_already_fetching_globally &&
				    vhd->pending_unique_domains >= dom_cap) {
					lwsl_notice("dht pending queries maxed out (globally %u unique, %s) from %s\n",
						    (unsigned int)vhd->pending_unique_domains,
						    is_tcp ? "tcp" : "udp", peer_ip);
					limited = 1;
				} else if (!is_already_fetching_ip &&
					   ip_domains_count >= 16) {
					lwsl_notice("dht pending queries IP limit maxed out (16 unique domains) from %s\n", peer_ip);
					limited = 1;
				} else if (ip_total_queries >= 64) {
					lwsl_notice("dht pending queries IP absolute limit (64) reached from %s\n", peer_ip);
					limited = 1;
				} else if ((uint32_t)lws_dll2_count(&vhd->pending_queries) >=
						q_cap) {
					lwsl_notice("dht pending queries absolute queue limit reached (%s) from %s\n",
						    is_tcp ? "tcp" : "udp", peer_ip);
					limited = 1;
				} else if (!is_already_fetching_globally &&
					   /*
					    * G-535: last, so a query something
					    * else refuses spends no fetch token
					    */
					   !auth_dns_dht_fetch_token(vhd, is_tcp,
								     src_key)) {
					lwsl_info("dht zone fetches rate limited, from %s\n",
						  peer_ip);
					limited = 1;
				}

				if (limited) {
					if (is_tcp)
						goto send_refused;

					/*
					 * G-571: over TCP it may still get one,
					 * from TCP's reserves and its own
					 * host's bucket.  Like an RRL slip, an
					 * empty TC=1 answer, the question and,
					 * for EDNS0, our OPT: never more than
					 * the query was, so it reflects
					 * nothing, and a real resolver asks
					 * again over TCP.  Not AA, we hold
					 * nothing for it.
					 */
					dbuf[0] = (uint8_t)(id >> 8);
					dbuf[1] = (uint8_t)(id & 0xff);
					rp = auth_dns_truncated(dbuf, dbuf, max_buf,
							(uint16_t)(0x8000 |
								(flags & 0x0100)),
							p + 12, qsec_len, edns,
							do_bit);
					if (!rp || lws_ptr_diff_size_t(rp, dbuf) > len)
						goto done;
					goto send_reply;
				}

#if (_LWS_ENABLED_LOGS & LLL_INFO)
				lwsl_info("Initiating DHT fetch for missing zone %s\n",
					  lws_json_purify(pn, base, (int)sizeof(pn), NULL));
#endif

				struct pending_dns_query *pq = malloc(sizeof(*pq));
				if (!pq) goto send_refused;
				memset(pq, 0, sizeof(*pq));
				pq->vhd = vhd;
				pq->wsi = wsi;
				if (delayed_q) pq->sa46_peer = delayed_q->sa46_peer;
				else if (!is_tcp && lws_get_udp(wsi)) pq->sa46_peer = lws_get_udp(wsi)->sa46;
				pq->is_tcp = is_tcp;
				lws_strncpy(pq->domain, base, sizeof(pq->domain));
				lws_strncpy(pq->src_key, src_key, sizeof(pq->src_key));
				pq->deadline = deadline;
				pq->packet_len = is_tcp ? (size_t)req_len : len;
				/*
				 * The stored length is what the replay uses as
				 * the packet end, so it must never exceed what
				 * we actually copied
				 */
				if (pq->packet_len > sizeof(pq->packet))
					pq->packet_len = sizeof(pq->packet);
				memcpy(pq->packet, p, pq->packet_len);

				if (!is_already_fetching_globally)
					vhd->pending_unique_domains++;

				lws_dll2_add_tail(&pq->list, &vhd->pending_queries);
				lws_sul_schedule(vhd->context, 0, &pq->sul_timeout,
						 pending_query_timeout_cb,
						 deadline > tnow ? deadline - tnow : 0);

				/* a query for a zone being fetched waits on that */
				if (is_already_fetching_globally)
					goto done;

				struct lws_dht_dnssec_fetch_zone_args fza;
				memset(&fza, 0, sizeof(fza));
				fza.vhost = vhd->vhost;
				fza.domain = base;
				fza.cb = auth_dns_fetch_cb;
				fza.opaque = vhd;

				if (vhd->dht_ops->fetch_zone(vhd->context, &fza)) {
					lwsl_notice("dht error\n");
				}
				goto done;
			}

send_refused:
			/*
			 * C-243: REFUSED is always composed from a clean
			 * header.  The DNSBL drop paths reach here from the
			 * answer branch, after the header (with a nonzero
			 * ANCOUNT) and the question were already written;
			 * falling into send_out: then appended a *second*
			 * header and question at the current rp and left the
			 * real RCODE at NOERROR.  Rewinding rp and
			 * recomposing rflags means no answer RR, and no
			 * stale count, can survive into a REFUSED reply.
			 */
			rp = dbuf + (is_tcp ? 2 : 0);
			rp[0] = (uint8_t)(id >> 8);
			rp[1] = (uint8_t)(id & 0xff);
			rflags = (uint16_t)(0x8400 | (flags & 0x0100) | 5);
			goto send_out;

send_nxdomain:
			{
				int domain_exists = 0;
				if (matched_ce) {
					int qln = (int)strlen(qname);
					lws_start_foreach_dll(struct lws_dll2 *, cd, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
						struct auth_dns_rrset *rs = lws_container_of(cd, struct auth_dns_rrset, list);
						int rnl = (int)strlen(rs->name);
						if (rnl > 0 && rs->name[rnl - 1] == '.') rnl--;
						if (rnl == qln && !strncmp(rs->name, qname, (size_t)rnl)) {
							domain_exists = 1;
							break;
						}
					} lws_end_foreach_dll(cd);
				}

				if (!domain_exists)
					rflags |= 3; /* NXDOMAIN */
			}
			/* Add SOA and NSEC3 into Authority section */
			int added_auth = 0;
			if (matched_ce) {
				struct auth_dns_rrset *soa_rs = NULL;
				lws_start_foreach_dll(struct lws_dll2 *, cd, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
					struct auth_dns_rrset *rs = lws_container_of(cd, struct auth_dns_rrset, list);
					if (rs->type == 6) { /* SOA */
						soa_rs = rs;
						break;
					}
				} lws_end_foreach_dll(cd);


				rp[2] = (uint8_t)(rflags >> 8); rp[3] = (uint8_t)(rflags & 0xff);
				rp[4] = 0; rp[5] = 1; /* QDCOUNT = 1 */
				rp[6] = 0; rp[7] = 0; /* ANCOUNT = 0 */

				/* Write standard DNS Question */
				uint8_t *rp_hdr = rp;
				uint8_t *rp_auth_count = rp + 8; /* Save pointer to NSCOUNT */
				uint8_t *rp_ar_count = rp + 10; /* Save pointer to ARCOUNT */
				int trunc = 0;
				/* the authority section leaves room for the OPT */
				size_t lim = max_buf - (edns ? LWS_AUTH_DNS_OPT_LEN : 0);
				rp[8] = 0; rp[9] = 0; /* NSCOUNT */
				rp[10] = 0; rp[11] = 0; /* ARCOUNT = 0 */
				rp += 12;

				int qlen = (int)(q - (p + 12));
				if ((size_t)(rp - dbuf) + 12 + (size_t)qlen > max_buf) {
					lwsl_notice("DNS: response too large for buffer\n");
					goto done;
				}
				memcpy(rp, p + 12, (size_t)qlen);
				rp += qlen;

				/* Serialize SOA */
				if (soa_rs && lws_dll2_get_head(&soa_rs->rr_list)) {
					struct auth_dns_rr *soa_rr = lws_container_of(lws_dll2_get_head(
						&soa_rs->rr_list), struct auth_dns_rr, list);
					if ((size_t)(rp - dbuf) + 16 + soa_rr->wire_rdata_len > lim)
						trunc = 1;
					else {
						int ql = (int)strlen(qname);
						int ol = (int)strlen(matched_ce->zone.origin);
						if (ol > 0 && matched_ce->zone.origin[ol - 1] == '.') ol--;
						uint16_t name_ptr = (uint16_t)(0xc000 | (0x0c + (ql > ol ? ql - ol : 0)));
						*rp++ = (uint8_t)(name_ptr >> 8); *rp++ = (uint8_t)(name_ptr & 0xff);

						*rp++ = 0x00; *rp++ = 0x06; /* Type SOA */
						*rp++ = 0x00; *rp++ = 0x01; /* Class IN */
						*rp++ = (uint8_t)(soa_rs->ttl >> 24); *rp++ = (uint8_t)(soa_rs->ttl >> 16);
						*rp++ = (uint8_t)(soa_rs->ttl >> 8); *rp++ = (uint8_t)(soa_rs->ttl);
						*rp++ = (uint8_t)(soa_rr->wire_rdata_len >> 8); *rp++ = (uint8_t)(soa_rr->wire_rdata_len);
						memcpy(rp, soa_rr->wire_rdata, soa_rr->wire_rdata_len);
						rp += soa_rr->wire_rdata_len;
						added_auth++;
					}
				}

				/*
				 * A validator can only trust the SOA (and so
				 * the negative answer's TTL) with its RRSIG
				 */
				if (do_bit && soa_rs && added_auth) {
					lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
						struct auth_dns_rrset *sg = lws_container_of(d, struct auth_dns_rrset, list);

						if (trunc || sg->type != 46 || strcmp(sg->name, soa_rs->name))
							continue;

						lws_start_foreach_dll(struct lws_dll2 *, d2, lws_dll2_get_head(&sg->rr_list)) {
							struct auth_dns_rr *rr = lws_container_of(d2, struct auth_dns_rr, list);

							if (rr->wire_rdata_len < 2 ||
							    ((rr->wire_rdata[0] << 8) | rr->wire_rdata[1]) != 6)
								continue;

							if (auth_dns_emit_rr(&rp, dbuf, lim, sg, rr,
									     matched_ce->zone.origin)) {
								trunc = 1;
								break;
							}
							added_auth++;
						} lws_end_foreach_dll(d2);
					} lws_end_foreach_dll(d);
				}

				/*
				 * Serialize the NSEC3 denial-of-existence
				 * proof and its RRSIGs, if the querier asked
				 * for DNSSEC.  C-238: only the (at most
				 * three) NSEC3 RRs RFC 5155 7.2 actually
				 * requires, not the whole chain.
				 */
				if (do_bit) {
					struct auth_dns_rrset *sel[LWS_AUTH_DNS_MAX_NSEC3_PROOF];
					int sn, sel_count;

					sel_count = auth_dns_nsec3_proof(
						&matched_ce->zone,
						&matched_ce->idx, qname, sel,
						LWS_ARRAY_SIZE(sel));

					for (sn = 0; sn < sel_count && !trunc; sn++) {
						struct auth_dns_rrset *n3 = sel[sn];

						lws_start_foreach_dll(struct lws_dll2 *, d2, lws_dll2_get_head(&n3->rr_list)) {
							struct auth_dns_rr *rr = lws_container_of(d2, struct auth_dns_rr, list);

							if (auth_dns_emit_rr(&rp, dbuf, lim, n3, rr,
									     matched_ce->zone.origin)) {
								trunc = 1;
								break;
							}
							added_auth++;
						} lws_end_foreach_dll(d2);

						/* ... and the RRSIG(s) covering it */

						lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
							struct auth_dns_rrset *sg = lws_container_of(d, struct auth_dns_rrset, list);

							if (trunc || sg->type != 46 || strcmp(sg->name, n3->name))
								continue;

							lws_start_foreach_dll(struct lws_dll2 *, d2, lws_dll2_get_head(&sg->rr_list)) {
								struct auth_dns_rr *rr = lws_container_of(d2, struct auth_dns_rr, list);

								if (rr->wire_rdata_len < 2 ||
								    ((rr->wire_rdata[0] << 8) | rr->wire_rdata[1]) != 50)
									continue;

								if (auth_dns_emit_rr(&rp, dbuf, lim, sg, rr,
										     matched_ce->zone.origin)) {
									trunc = 1;
									break;
								}
								added_auth++;
							} lws_end_foreach_dll(d2);
						} lws_end_foreach_dll(d);
					}

				}

				if (trunc) {
					/*
					 * an incomplete proof is not a proof;
					 * say so rather than emit a partial one
					 */
					rp = auth_dns_truncated(rp_hdr, dbuf, max_buf,
								rflags, p + 12,
								qsec_len, edns,
								do_bit);
					if (!rp)
						goto done;
					goto after_refused;
				}

				/* Update Authority Count dynamically */
				rp_auth_count[0] = (uint8_t)(added_auth >> 8);
				rp_auth_count[1] = (uint8_t)(added_auth & 0xff);

				/*
				 * Answer EDNS with EDNS, as the positive path
				 * does: without the OPT echoing DO, a
				 * resolver cannot tell this responder speaks
				 * DNSSEC at all
				 */
				if (edns) {
					rp = auth_dns_opt(rp, do_bit);
					rp_ar_count[1] = 1;
				}


				goto after_refused;
			}

send_out:
			rp[2] = (uint8_t)(rflags >> 8); rp[3] = (uint8_t)(rflags & 0xff);
			rp[4] = 0; rp[5] = 1; /* QDCOUNT = 1 */
			rp[6] = 0; rp[7] = 0; /* ANCOUNT = 0 */
			rp[8] = 0; rp[9] = 0; /* NSCOUNT = 0 */
			rp[10] = 0; rp[11] = 0; /* ARCOUNT = 0 */
			rp += 12;
			int qlen = (int)(q - (p + 12));
			if ((size_t)(rp - dbuf) + 12 + (size_t)qlen > max_buf) {
				lwsl_notice("DNS: response too large for buffer\n");
				goto done;
			}
			memcpy(rp, p + 12, (size_t)qlen);
			rp += qlen;

after_refused:
			;
		} else {
			/* the answer section leaves room for the OPT */
			size_t lim = max_buf - (edns ? LWS_AUTH_DNS_OPT_LEN : 0);
			int anc = 0, trunc = 0;
			size_t total_size = lws_ptr_diff_size_t(rp, dbuf) + 12 + (size_t)(q - (p + 12));
			lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&found_rs->rr_list)) {
				struct auth_dns_rr *rr = lws_container_of(d, struct auth_dns_rr, list);
				if (total_size + 12 + (size_t)rr->wire_rdata_len > lim) {
					trunc = 1;
					break;
				}
				total_size += 12 + (size_t)rr->wire_rdata_len;
				anc++;
			} lws_end_foreach_dll(d);

			int added_rrsig = 0;
			if (do_bit && matched_ce && !trunc) {
				lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
					struct auth_dns_rrset *rs = lws_container_of(d, struct auth_dns_rrset, list);
					if (rs->type == 46 && !strcmp(rs->name, found_rs->name) && rs->class_ == qclass) {
						lws_start_foreach_dll(struct lws_dll2 *, d2, lws_dll2_get_head(&rs->rr_list)) {
							struct auth_dns_rr *rr = lws_container_of(d2, struct auth_dns_rr, list);
							if (rr->wire_rdata_len >= 2 && ((rr->wire_rdata[0] << 8) | rr->wire_rdata[1]) == found_rs->type) {
								if (total_size + 12 + (size_t)rr->wire_rdata_len > lim) {
									trunc = 1;
									break;
								}
								total_size += 12 + (size_t)rr->wire_rdata_len;
								added_rrsig++;
							}
						} lws_end_foreach_dll(d2);
					}
				} lws_end_foreach_dll(d);
			}

			/*
			 * G-289 / G-280: an RRset that does not fit whole is not
			 * sent in part: the querier gets the question with TC
			 * and asks again over TCP.  That reveals nothing, so the
			 * DNSBL checks on the answer are for the TCP retry.
			 */
			if (trunc) {
				rp = auth_dns_truncated(rp, dbuf, max_buf, rflags,
							p + 12, qsec_len, edns,
							do_bit);
				if (!rp)
					goto done;
				goto send_reply;
			}

			int added_opt = edns;

			rp[2] = (uint8_t)(rflags >> 8); rp[3] = (uint8_t)(rflags & 0xff);
			rp[4] = 0; rp[5] = 1;
			rp[6] = (uint8_t)((anc + added_rrsig) >> 8); rp[7] = (uint8_t)((anc + added_rrsig) & 0xff);
			rp[8] = 0; rp[9] = 0;
			rp[10] = (uint8_t)(added_opt >> 8); rp[11] = (uint8_t)(added_opt & 0xff);
			rp += 12;
			int qlen = (int)(q - (p + 12));
			if ((size_t)(rp - dbuf) + 12 + (size_t)qlen > max_buf) {
				lwsl_notice("DNS: response too large for buffer\n");
				goto done;
			}
			memcpy(rp, p + 12, (size_t)qlen);
			rp += qlen;

			int added = 0;

			if (dnsbl_check) {
				auth_dns_dnsbl_targets_t tg;

				tg.count = 0;
				auth_dns_dnsbl_target_name(&tg, qname);
				auth_dns_dnsbl_target_rrset(&tg, found_rs);

				switch (auth_dns_dnsbl_gate(vhd, wsi, delayed_q,
						is_tcp, p, is_tcp ?
						(size_t)req_len : len, qname,
						&tg, peer_ip,
						dnsbl_check == 2)) {
				case AUTH_DNS_DNSBL_REFUSE:
					goto send_refused;
				case AUTH_DNS_DNSBL_HELD:
					goto done;
				}
			}

			lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&found_rs->rr_list)) {
				if (added >= anc) break;
				struct auth_dns_rr *rr = lws_container_of(d, struct auth_dns_rr, list);
				*rp++ = 0xc0; *rp++ = 0x0c; /* Pointer to question name */
				*rp++ = (uint8_t)(qtype >> 8); *rp++ = (uint8_t)(qtype & 0xff);
				*rp++ = (uint8_t)(qclass >> 8); *rp++ = (uint8_t)(qclass & 0xff);
				*rp++ = (uint8_t)(found_rs->ttl >> 24); *rp++ = (uint8_t)((found_rs->ttl >> 16) & 0xff);
				*rp++ = (uint8_t)((found_rs->ttl >> 8) & 0xff); *rp++ = (uint8_t)(found_rs->ttl & 0xff);
				*rp++ = (uint8_t)(rr->wire_rdata_len >> 8); *rp++ = (uint8_t)(rr->wire_rdata_len & 0xff);
				memcpy(rp, rr->wire_rdata, rr->wire_rdata_len);
				rp += rr->wire_rdata_len;
				added++;
			} lws_end_foreach_dll(d);

			if (added_rrsig > 0 && matched_ce) {
				int a_rssig = 0;
				lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&matched_ce->zone.rrset_list)) {
					struct auth_dns_rrset *rs = lws_container_of(d, struct auth_dns_rrset, list);
					if (rs->type == 46 && !strcmp(rs->name, found_rs->name) && rs->class_ == qclass) {
						lws_start_foreach_dll(struct lws_dll2 *, d2, lws_dll2_get_head(&rs->rr_list)) {
							if (a_rssig >= added_rrsig) break;
							struct auth_dns_rr *rr = lws_container_of(d2, struct auth_dns_rr, list);
							if (rr->wire_rdata_len >= 2 && ((rr->wire_rdata[0] << 8) | rr->wire_rdata[1]) == found_rs->type) {
								*rp++ = 0xc0; *rp++ = 0x0c; /* Pointer to question name */
								*rp++ = (uint8_t)(46 >> 8); *rp++ = (uint8_t)(46 & 0xff);
								*rp++ = (uint8_t)(qclass >> 8); *rp++ = (uint8_t)(qclass & 0xff);
								*rp++ = (uint8_t)(rs->ttl >> 24); *rp++ = (uint8_t)((rs->ttl >> 16) & 0xff);
								*rp++ = (uint8_t)((rs->ttl >> 8) & 0xff); *rp++ = (uint8_t)(rs->ttl & 0xff);
								*rp++ = (uint8_t)(rr->wire_rdata_len >> 8); *rp++ = (uint8_t)(rr->wire_rdata_len & 0xff);
								memcpy(rp, rr->wire_rdata, rr->wire_rdata_len);
								rp += rr->wire_rdata_len;
								a_rssig++;
							}
						} lws_end_foreach_dll(d2);
					}
				} lws_end_foreach_dll(d);
			}

			if (added_opt)
				rp = auth_dns_opt(rp, do_bit);
		}

send_reply:
		pss->len = (int)(rp - dbuf);

		if (is_tcp) {
			int plen = pss->len - 2;
			dbuf[0] = (uint8_t)(plen >> 8);
			dbuf[1] = (uint8_t)(plen & 0xff);
			lws_callback_on_writable(wsi);
		} else {
			if (reason == LWS_CALLBACK_USER && delayed_q) {
				int sockfd = lws_get_socket_fd(wsi);
				if (sockfd >= 0) {
					struct sockaddr *sa = (struct sockaddr *)&delayed_q->sa46_peer;
					socklen_t salen = delayed_q->sa46_peer.sa4.sin_family == AF_INET6 ?
							sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);

					ssize_t snt = sendto(sockfd, (char *)dbuf, (size_t)pss->len, 0, sa, salen);
					if (snt < 0) {
						lwsl_err("%s: sendto failed on fd %d: err %d\n", __func__, sockfd, errno);
					} else
						lwsl_info("%s: sendto succeeded %ld bytes to delayed peer on fd %d\n", __func__, (long)snt, sockfd);
				}
			} else {
				lws_write(wsi, dbuf, (size_t)pss->len, LWS_WRITE_RAW);
			}
			pss->len = 0;
		}

done:
		if (is_tcp && reason == LWS_CALLBACK_RAW_RX) {
			int consumed = req_len + 2;
			if (consumed < pss->rx_len) {
				memmove(pss->rx_buf, pss->rx_buf + consumed, (size_t)(pss->rx_len - consumed));
				pss->rx_len -= consumed;
			} else {
				pss->rx_len = 0;
			}
		}
		} break;

	case LWS_CALLBACK_RAW_WRITEABLE:
		if (pss->len) {
			lws_write(wsi, pss->buf + LWS_PRE, (size_t)pss->len, LWS_WRITE_RAW);
			pss->len = 0;
		}
		break;

	default:
		break;
	}

	return 0;
}

#define LWS_PLUGIN_PROTOCOL_AUTH_DNS \
	{ \
		"protocol-lws-auth-dns", \
		callback_auth_dns, \
		sizeof(struct per_session_data__auth_dns), \
		1024, 0, NULL, 0\
	}

#if !defined (LWS_PLUGIN_STATIC)
LWS_VISIBLE const struct lws_protocols lws_auth_dns_protocols[] = {
	LWS_PLUGIN_PROTOCOL_AUTH_DNS
};

/*
 * The exported lws_plugin_protocol_t struct MUST be named EXACTLY the same as
 * your plugin's shared object suffix (after removing 'libprotocol_').
 * lwsws uses this exact string directly in its dlsym() lookup on startup.
 */
LWS_VISIBLE const lws_plugin_protocol_t lws_auth_dns = {
	.hdr = {
		.name = "lws auth dns",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC
	},
	.protocols = lws_auth_dns_protocols,
	.count_protocols = LWS_ARRAY_SIZE(lws_auth_dns_protocols),
	.extensions = NULL,
	.count_extensions = 0,
};
#endif

#endif
