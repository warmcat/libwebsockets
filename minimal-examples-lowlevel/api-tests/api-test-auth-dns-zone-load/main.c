/*
 * lws-api-test-auth-dns-zone-load
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Zone text can come from the DHT, so the zone loader must not take time
 * quadratic in what the text holds.  Each RR line has to find the RRset its
 * owner name, type and class belong to: that is looked up in an index the
 * load keeps, not by walking every RRset so far.
 *
 * The test loads a zone of ZL_OWNERS owner names, each given an A RR in a
 * first pass over them and a second A RR in a second, with every other one
 * also given an AAAA in between, so the RRs of one RRset are far apart in the
 * text.  It checks every RR went to the right RRset, and the RRsets are in
 * the order they first appeared.
 *
 * It also loads the same zone for a sixteenth of the owners: sixteen times
 * the text must take about sixteen times as long, not 256.  More than
 * ZL_MAX_GROWTH times as long, between the two, fails.
 *
 * Under ctest -j a load as long as the whole zone's is preempted many times
 * where the small one is not, and the M1 moves it between fast and slow
 * cores: on the macOS builder, wall time grew 8 - 16x for four times the
 * text in every pair of a run, as much as quadratic would at that ratio.
 * So the loads are timed by the cpu time the process used, which the jobs
 * around it don't add to, the ratio is wide enough that a slow core costing
 * up to 4x still passes, and the small and the whole zone are loaded back
 * to back, as a pair, ZL_TRIES times, the pair that grew least being taken:
 * a move to a slower core spoils only the pair it lands in.
 */

#include <libwebsockets.h>

#include <string.h>
#include <stdlib.h>
#if !defined(WIN32)
#include <sys/resource.h>
#endif

#define ZL_OWNERS	20000
#define ZL_SMALL	(ZL_OWNERS / 16)
#define ZL_MAX_GROWTH	64
#define ZL_TRIES	3

static const char zone_head[] =
	"$ORIGIN example.com.\n"
	"$TTL 3600\n"
	"@ IN SOA ns1.example.com. hostmaster.example.com. "
		"( 1 3600 1800 604800 3600 )\n";

static int
zl_rr_count(const struct auth_dns_rrset *rs)
{
	return (int)rs->rr_list.count;
}

/*
 * The cpu time this process has used, user and system.  Windows counts
 * it in scheduler ticks, coarser than the small load takes, so there it is
 * wall time.
 */
static lws_usec_t
zl_cpu_usecs(void)
{
#if defined(WIN32)
	return lws_now_usecs();
#else
	struct rusage ru;

	if (getrusage(RUSAGE_SELF, &ru))
		return 0;

	return ((lws_usec_t)ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) *
			LWS_US_PER_SEC + ru.ru_utime.tv_usec + ru.ru_stime.tv_usec;
#endif
}

/* load the zone for owners names into z, returning the cpu time it took */

static lws_usec_t
zl_load(struct auth_dns_zone *z, int owners)
{
	size_t alloc = sizeof(zone_head) + (size_t)owners * 3 * 48, o;
	int n, pass;
	lws_usec_t t;
	char *buf;

	memset(z, 0, sizeof(*z));

	buf = malloc(alloc);
	if (!buf)
		return -1;

	o = (size_t)lws_snprintf(buf, alloc, "%s", zone_head);
	for (pass = 0; pass < 3; pass++)
		for (n = 0; n < owners; n++) {
			if (pass == 1) {
				if (n & 1)
					continue;
				o += (size_t)lws_snprintf(buf + o, alloc - o,
					"h%d IN AAAA 2001:db8::%x\n", n, n);
				continue;
			}
			o += (size_t)lws_snprintf(buf + o, alloc - o,
				"h%d IN A 192.0.2.%d\n", n, pass ? 2 : 1);
		}

	t = zl_cpu_usecs();
	n = lws_auth_dns_parse_zone_buf(buf, o, z);
	t = zl_cpu_usecs() - t;
	free(buf);

	if (n) {
		lwsl_err("FAILED: the zone did not load\n");
		return -1;
	}

	lwsl_user("%u RRsets from %zu bytes in %lldus\n",
		  (unsigned int)z->rrset_list.count, o, (long long)t);

	/* not nothing, so the growth can be taken */
	return t ? t : 1;
}

int
main(int argc, const char **argv)
{
	lws_usec_t tq, t, best_q = 0, best_t = 0;
	struct auth_dns_rrset *rs;
	int fails = 0, idx = 0, n;
	struct auth_dns_zone z;
	struct lws_dll2 *d;
	char name[64];

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN, NULL);
	lwsl_user("LWS API Test - auth dns zone load\n");

	/* z keeps the last whole zone, for the checks after */

	for (n = 0; n < ZL_TRIES; n++) {
		if (n)
			lws_auth_dns_free_zone(&z);
		tq = zl_load(&z, ZL_SMALL);
		lws_auth_dns_free_zone(&z);
		if (tq < 0)
			return 1;
		t = zl_load(&z, ZL_OWNERS);
		if (t < 0) {
			lws_auth_dns_free_zone(&z);
			return 1;
		}

		/* t / tq < best_t / best_q, without dividing */
		if (!n || t * best_q < best_t * tq) {
			best_q = tq;
			best_t = t;
		}
	}

	if (best_t > best_q * ZL_MAX_GROWTH) {
		lwsl_err("FAILED: %d times the zone took %lld times as "
			 "long\n", ZL_OWNERS / ZL_SMALL,
			 (long long)(best_t / best_q));
		fails++;
	}

	/* the SOA, then each owner's A, then the even owners' AAAAs */

	if (z.rrset_list.count != 1 + ZL_OWNERS + ZL_OWNERS / 2) {
		lwsl_err("FAILED: %u RRsets, expected %d\n",
			 (unsigned int)z.rrset_list.count,
			 1 + ZL_OWNERS + ZL_OWNERS / 2);
		fails++;
	}

	d = lws_dll2_get_head(&z.rrset_list);
	if (d)
		d = d->next; /* past the SOA */

	for (; d && !fails; d = d->next, idx++) {
		int aaaa = idx >= ZL_OWNERS;
		int owner = aaaa ? (idx - ZL_OWNERS) * 2 : idx;

		rs = lws_container_of(d, struct auth_dns_rrset, list);
		lws_snprintf(name, sizeof(name), "h%d.example.com.", owner);

		if (strcmp(rs->name, name) || rs->type != (aaaa ? 28 : 1) ||
		    zl_rr_count(rs) != (aaaa ? 1 : 2)) {
			lwsl_err("FAILED: RRset %d is %s type %d with %d RRs, "
				 "expected %s type %d with %d\n", idx,
				 rs->name, rs->type, zl_rr_count(rs), name,
				 aaaa ? 28 : 1, aaaa ? 1 : 2);
			fails++;
		}
	}

	lws_auth_dns_free_zone(&z);

	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
