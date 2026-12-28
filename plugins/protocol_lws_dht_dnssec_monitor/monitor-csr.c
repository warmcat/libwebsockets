/*
 * libwebsockets - protocol - dht_dnssec_monitor
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation:
 *  version 2.1 of the License.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA  02110-1301  USA
 *
 * Certs whose private key their client holds
 *
 * The host a cert is for can keep the cert's private key to itself: it makes
 * the key and a CSR, and only the cert comes back to it, through the cert
 * distribution server.  The admin says so per cert, and the root process
 * notes it with a marker next to the cert's ACME config, which the ACME
 * client and the cert distribution server's stub both go by:
 *
 *   <base-dir>/domains/<domain>/conf.d/<fqdn>.client-key
 *
 * What is going on with such a cert is kept next to its certs, in files named
 * after it, all of them public:
 *
 *   <base-dir>/domains/<domain>/certs/<env>/csr/<fqdn>.csr
 *	the CSR its client sent that is waiting to be issued, the base64url
 *	of its DER, filed by the cert distribution server's stub
 *   .../csr/<fqdn>.issued
 *	the CSR the cert we have was issued for: the same file, renamed here
 *	once the ACME client has had the cert stored
 *   .../csr/<fqdn>.renew
 *	the cert is to be reissued: nobody here can do that without a new
 *	CSR, so the stub tells the client when it next asks
 *
 * The ACME client can read none of that, so it asks the root process, and
 * this is what the root process answers from.
 */

#if !defined(LWS_PLUGIN_STATIC)
#define LWS_DLL
#define LWS_INTERNAL
#include <libwebsockets.h>
#endif

#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "private.h"

int
monitor_csr_valid(const char *csr, size_t len)
{
	size_t n;

	if (!len || len > MON_CSR_B64_MAX)
		return 0;

	for (n = 0; n < len; n++)
		if (!((csr[n] >= 'A' && csr[n] <= 'Z') ||
		      (csr[n] >= 'a' && csr[n] <= 'z') ||
		      (csr[n] >= '0' && csr[n] <= '9') ||
		      csr[n] == '-' || csr[n] == '_'))
			return 0;

	return 1;
}

int
monitor_csr_path(const struct monitor_csr *c, const char *kind, char *path,
		 size_t len)
{
	return (size_t)lws_snprintf(path, len, "%s/domains/%s/certs/%s/csr/%s.%s",
				    c->base_dir, c->domain, c->env, c->fqdn,
				    kind) >= len - 1;
}

int
monitor_csr_read(const char *path, char *buf)
{
	ssize_t n;
	char over;
	int fd;

	/* whatever happens, the caller is left holding a string */
	buf[0] = '\0';

	fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0)
		return errno == ENOENT ? 0 : -1;

	/* a file with more in it than a CSR can have isn't cut down to one */
	n = read(fd, buf, MON_CSR_B64_MAX);
	if (n > 0 && read(fd, &over, 1))
		n = -1;
	close(fd);

	if (n <= 0 || !monitor_csr_valid(buf, (size_t)n)) {
		buf[0] = '\0';

		return -1;
	}

	buf[n] = '\0';

	return (int)n;
}

void
monitor_csr_state(const struct monitor_csr *c, int *waiting, int *renew)
{
	char path[1024];
	struct stat st;

	*waiting = !monitor_csr_path(c, "csr", path, sizeof(path)) &&
		   !stat(path, &st);
	*renew = !monitor_csr_path(c, "renew", path, sizeof(path)) &&
		 !stat(path, &st);
}

int
monitor_csr_issued(const struct monitor_csr *c, const char *csr, size_t len)
{
	char path[1024], to[1024], waiting[MON_CSR_B64_MAX + 1];
	int n;

	if (!monitor_csr_valid(csr, len) ||
	    monitor_csr_path(c, "csr", path, sizeof(path)) ||
	    monitor_csr_path(c, "issued", to, sizeof(to))) {
		errno = EINVAL;
		return -1;
	}

	/*
	 * If the client sent another CSR meanwhile, that one stays waiting,
	 * and so does any reissue: the cert just stored isn't for it, and the
	 * ACME client finds it waiting when it looks again
	 */
	n = monitor_csr_read(path, waiting);
	if (n < 0 || (size_t)n != len || memcmp(waiting, csr, len))
		return MON_CSR_SUPERSEDED;

	if (rename(path, to))
		return -1;

	/* the reissue that was wanted has happened */
	if (!monitor_csr_path(c, "renew", path, sizeof(path)))
		unlink(path);

	return MON_CSR_ISSUED;
}

int
monitor_csr_renew(const struct monitor_csr *c)
{
	char path[1024];
	int fd;

	if (monitor_csr_path(c, "renew", path, sizeof(path))) {
		errno = ENAMETOOLONG;
		return -1;
	}

	fd = open(path, O_CREAT | O_WRONLY | O_NOFOLLOW, 0640);
	if (fd < 0)
		return -1;
	close(fd);

	return 0;
}
