/*
 * lws-api-test-dnssec-monitor-csr
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 * Note: CC0 1.0 Universal Public Domain Dedication
 *
 * Exercises what the dnssec-monitor root process keeps about certs whose
 * private key their client holds (monitor-csr.c), on a scratch tree laid out
 * like its base dir.
 *
 * Covered behaviours:
 *
 *  - a CSR is the base64url of its DER and nothing else, up to what the ACME
 *    client can carry to the CA
 *  - with nothing filed, no CSR is waiting and no reissue wanted; a filed
 *    CSR is read back as it was filed, and one that can't be a CSR is an
 *    error, not "none", that leaves its caller none of what was there
 *  - when the cert for the waiting CSR was stored, that CSR becomes the one
 *    the cert was issued for and a wanted reissue is over
 *  - when the client filed another CSR meanwhile, that one stays waiting
 *    and the reissue stays wanted
 *  - a reissue can be left for the client more than once, and can't be when
 *    there is nowhere to leave it
 *  - a name too long for a path is refused, not cut
 */

#include <libwebsockets.h>

#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "private.h"

#define MCT_FQDN	"www.a.com"
#define MCT_CSR1	"MIIBCzCBsgIBADAeMRwwGgYDVQQDDBN3d3cuYS5jb20_-abc"
#define MCT_CSR2	"MIIBCzCBsgIBADAeMRwwGgYDVQQDDBN3d3cuYS5jb20_-xyz"

static char base[256];
static int fails, oks;

static void
mct_result(const char *name, int bad)
{
	if (bad) {
		lwsl_err("%s: FAIL\n", name);
		fails++;
	} else
		oks++;
}

static int
mct_expect(int cond, const char *what)
{
	if (!cond) {
		lwsl_err("FAILED: %s\n", what);

		return 1;
	}

	return 0;
}

static void
mct_path(char *p, size_t len, const char *kind)
{
	lws_snprintf(p, len, "%s/domains/a.com/certs/production/csr/"
		     MCT_FQDN ".%s", base, kind);
}

/* file something the way the cert distribution server's stub files a CSR */

static int
mct_file(const char *kind, const char *content)
{
	size_t len = strlen(content);
	char p[512];
	ssize_t n;
	int fd;

	mct_path(p, sizeof(p), kind);
	fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0640);
	if (fd < 0) {
		lwsl_err("unable to write %s\n", p);

		return 1;
	}
	n = write(fd, content, len);
	close(fd);

	return n != (ssize_t)len;
}

static int
mct_there(const char *kind)
{
	struct stat st;
	char p[512];

	mct_path(p, sizeof(p), kind);

	return !stat(p, &st);
}

static void
mct_unlink(const char *kind)
{
	char p[512];

	mct_path(p, sizeof(p), kind);
	unlink(p);
}

static int
mct_valid(void)
{
	char big[MON_CSR_B64_MAX + 2];
	int bad = 0;

	memset(big, 'A', sizeof(big));

	bad |= mct_expect(monitor_csr_valid(MCT_CSR1, strlen(MCT_CSR1)),
			  "a base64url CSR is one");
	bad |= mct_expect(monitor_csr_valid(big, MON_CSR_B64_MAX),
			  "the biggest is one");
	bad |= mct_expect(!monitor_csr_valid(big, MON_CSR_B64_MAX + 1),
			  "a bigger one isn't");
	bad |= mct_expect(!monitor_csr_valid("", 0), "an empty one isn't");
	bad |= mct_expect(!monitor_csr_valid("MIIB+zCB/g==", 12),
			  "base64 isn't base64url");
	bad |= mct_expect(!monitor_csr_valid("MIIB\nzCB", 8),
			  "nor is anything with a newline");
	bad |= mct_expect(!monitor_csr_valid("MIIB\"zCB", 8),
			  "nor with a quote");
	bad |= mct_expect(!monitor_csr_valid("MIIB\0zCB", 8),
			  "nor with a NUL");

	return bad;
}

static int
mct_read(const struct monitor_csr *c)
{
	char p[512], csr[MON_CSR_B64_MAX + 1], big[MON_CSR_B64_MAX + 2];
	int bad = 0, waiting = 1, renew = 1;

	mct_path(p, sizeof(p), "csr");

	monitor_csr_state(c, &waiting, &renew);
	bad |= mct_expect(!waiting && !renew, "nothing filed, nothing waits");
	memset(csr, 'A', sizeof(csr));
	bad |= mct_expect(!monitor_csr_read(p, csr) && !csr[0],
			  "no CSR is none");

	bad |= mct_file("csr", MCT_CSR1);
	monitor_csr_state(c, &waiting, &renew);
	bad |= mct_expect(waiting && !renew, "a filed CSR waits");
	bad |= mct_expect(monitor_csr_read(p, csr) == (int)strlen(MCT_CSR1) &&
			  !strcmp(csr, MCT_CSR1), "and reads back as filed");

	memset(big, 'A', MON_CSR_B64_MAX);
	big[MON_CSR_B64_MAX] = '\0';
	bad |= mct_file("csr", big);
	bad |= mct_expect(monitor_csr_read(p, csr) == MON_CSR_B64_MAX,
			  "the biggest reads back");
	big[MON_CSR_B64_MAX] = 'A';
	big[MON_CSR_B64_MAX + 1] = '\0';
	bad |= mct_file("csr", big);
	bad |= mct_expect(monitor_csr_read(p, csr) == -1 && !csr[0],
			  "a bigger one is an error, and none of it is kept");

	bad |= mct_file("csr", "");
	bad |= mct_expect(monitor_csr_read(p, csr) == -1,
			  "an empty file is an error, not none");
	bad |= mct_file("csr", MCT_CSR1 "\n");
	bad |= mct_expect(monitor_csr_read(p, csr) == -1 && !csr[0],
			  "so is one that isn't only base64url");

	/* a link isn't followed to something else's content */
	mct_unlink("csr");
	bad |= mct_file("other", MCT_CSR1);
	bad |= mct_expect(!symlink(MCT_FQDN ".other", p), "link made");
	bad |= mct_expect(monitor_csr_read(p, csr) == -1,
			  "a link is an error, not what it points at");
	mct_unlink("csr");
	mct_unlink("other");

	return bad;
}

static int
mct_issued(const struct monitor_csr *c)
{
	char p[512], csr[MON_CSR_B64_MAX + 1];
	int bad = 0, waiting, renew;

	/* the one waiting is the one issued */

	bad |= mct_file("csr", MCT_CSR1);
	bad |= mct_expect(!monitor_csr_renew(c), "reissue left for the client");
	bad |= mct_expect(!monitor_csr_renew(c), "and again");
	monitor_csr_state(c, &waiting, &renew);
	bad |= mct_expect(waiting && renew, "CSR waiting, reissue wanted");

	bad |= mct_expect(monitor_csr_issued(c, MCT_CSR1, strlen(MCT_CSR1)) ==
			  MON_CSR_ISSUED, "issued");
	monitor_csr_state(c, &waiting, &renew);
	bad |= mct_expect(!waiting && !renew, "nothing waits after it");
	mct_path(p, sizeof(p), "issued");
	bad |= mct_expect(monitor_csr_read(p, csr) == (int)strlen(MCT_CSR1) &&
			  !strcmp(csr, MCT_CSR1), "the cert is noted as its");

	/* told again, with nothing waiting: nothing changes */

	bad |= mct_expect(monitor_csr_issued(c, MCT_CSR1, strlen(MCT_CSR1)) ==
			  MON_CSR_SUPERSEDED, "issued twice is not issued");
	bad |= mct_expect(mct_there("issued"), "what it was issued for stays");

	/* the client filed another while the first was being issued */

	bad |= mct_file("csr", MCT_CSR2);
	bad |= mct_expect(!monitor_csr_renew(c), "reissue left for the client");
	bad |= mct_expect(monitor_csr_issued(c, MCT_CSR1, strlen(MCT_CSR1)) ==
			  MON_CSR_SUPERSEDED, "superseded");
	monitor_csr_state(c, &waiting, &renew);
	bad |= mct_expect(waiting && renew, "the newer CSR and reissue wait");
	mct_path(p, sizeof(p), "csr");
	bad |= mct_expect(monitor_csr_read(p, csr) == (int)strlen(MCT_CSR2) &&
			  !strcmp(csr, MCT_CSR2), "the newer CSR is untouched");
	mct_path(p, sizeof(p), "issued");
	bad |= mct_expect(monitor_csr_read(p, csr) == (int)strlen(MCT_CSR1) &&
			  !strcmp(csr, MCT_CSR1), "the cert is still the old");

	/* a prefix of the one waiting isn't it */

	bad |= mct_expect(monitor_csr_issued(c, MCT_CSR2,
					     strlen(MCT_CSR2) - 1) ==
			  MON_CSR_SUPERSEDED, "a prefix is not the CSR");

	/* then that one is issued, replacing the note of the first */

	bad |= mct_expect(monitor_csr_issued(c, MCT_CSR2, strlen(MCT_CSR2)) ==
			  MON_CSR_ISSUED, "the newer one issued");
	bad |= mct_expect(monitor_csr_read(p, csr) == (int)strlen(MCT_CSR2) &&
			  !strcmp(csr, MCT_CSR2), "the cert is noted as its");
	monitor_csr_state(c, &waiting, &renew);
	bad |= mct_expect(!waiting && !renew, "nothing waits after it");

	/* what can't be a CSR was never waiting */

	bad |= mct_expect(monitor_csr_issued(c, "not a csr", 9) == -1,
			  "a non-CSR is refused");

	mct_unlink("issued");

	return bad;
}

static int
mct_names(void)
{
	struct monitor_csr c = { base, "production", "nodir.com",
				 "www.nodir.com" };
	char p[64], longname[1100];
	int bad = 0;

	/* nowhere to leave it */
	bad |= mct_expect(monitor_csr_renew(&c) == -1,
			  "no csr dir, no reissue left");

	bad |= mct_expect(monitor_csr_path(&c, "csr", p, sizeof(p)) ||
			  strlen(base) < 16, "a path that doesn't fit is said");

	memset(longname, 'a', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = '\0';
	c.domain = "a.com";
	c.fqdn = longname;
	bad |= mct_expect(monitor_csr_renew(&c) == -1,
			  "a name too long is refused");
	bad |= mct_expect(monitor_csr_issued(&c, MCT_CSR1, strlen(MCT_CSR1)) ==
			  -1, "for issuing too");

	return bad;
}

int
main(int argc, const char **argv)
{
	static const char * const dirs[] = { "", "/domains", "/domains/a.com",
		"/domains/a.com/certs", "/domains/a.com/certs/production",
		"/domains/a.com/certs/production/csr" };
	struct monitor_csr c = { base, "production", "a.com", MCT_FQDN };
	char p[512];
	size_t n;

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN, NULL);
	lwsl_user("LWS API selftest: dnssec-monitor client-key cert CSRs\n");

	lws_snprintf(base, sizeof(base), "monitor-csr-%d", (int)getpid());
	for (n = 0; n < LWS_ARRAY_SIZE(dirs); n++) {
		lws_snprintf(p, sizeof(p), "%s%s", base, dirs[n]);
		if (mkdir(p, 0700)) {
			lwsl_err("unable to make %s\n", p);

			return 1;
		}
	}

	mct_result("valid", mct_valid());
	mct_result("read", mct_read(&c));
	mct_result("issued", mct_issued(&c));
	mct_result("names", mct_names());

	lws_dir(base, NULL, lws_dir_rm_rf_cb);
	rmdir(base);

	lwsl_user("Completed: PASS: %d, FAIL: %d\n", oks, fails);

	return !(oks && !fails);
}
