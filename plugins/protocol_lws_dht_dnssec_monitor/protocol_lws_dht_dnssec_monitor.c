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
 *  This plugin monitors a config directory and a zone directory to automate
 *  DNSSEC signing tasks over operations exported by lws-dht-dnssec.
 */

#if !defined (LWS_PLUGIN_STATIC)
#define LWS_DLL
#define LWS_INTERNAL
#include <libwebsockets.h>
#endif

#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>

#include "../../lib/tls/private-lib-tls.h"

#if defined(WIN32) || defined(_WIN32)
#else
#include <sys/wait.h>
#endif

#include "private.h"

#define ACME_PROFILES_MAGIC 0xAC3E0001
struct acme_profiles_fetch_info {
	uint32_t magic;
	struct pss *root_pss;
	struct lejp_ctx jctx;
	/* members of the compact "profiles" object we reply with */
	char profiles[1024];
	size_t profiles_len;
	/* a CONNECTION_ERROR can arrive while we are still inside
	 * lws_client_connect_via_info(): it's held for the caller then */
	char err[128];
	char in_connect;
	char failed_early;
	char parse_ok;
};

#define CERT_CHECK_MAGIC 0xCE670001
struct cert_check_info {
	uint32_t magic;
	char fqdn[128];
	char domain[128];
	int port;
	int starttls_state; /* 0=none, 1=wait 220, 2=sent EHLO, 3=wait 250, 4=sent STARTTLS, 5=wait 220 */
	/* as for acme_profiles_fetch_info */
	char err[128];
	char in_connect;
	char failed_early;
};

struct cert_check_result {
	char fqdn[128];
	int port;
	int status_err;
	char msg[256];
	char local_msg[128];
	char issuer[128];
};


extern const struct lws_protocols lws_dht_dnssec_monitor_protocols[];

/*
 * The root process signs the zones but runs no DHT: hand it the current
 * ext-ips payload as one line on its stdin, the control channel described
 * in monitor-extip.c
 */

static void
monitor_ctl_forward_ext_ips(struct vhd *vhd)
{
	char line[sizeof(vhd->ext_ips) + 1];
	lws_filefd_type fd;
	size_t n, m;

	if (!vhd->lsp || !vhd->ext_ips[0])
		return;

	n = strlen(vhd->ext_ips);
	memcpy(line, vhd->ext_ips, n);
	/* the payload must not break the line framing */
	for (m = 0; m < n; m++)
		if (line[m] == '\n' || line[m] == '\r')
			line[m] = ' ';
	line[n++] = '\n';

	fd = lws_spawn_get_fd_stdxxx(vhd->lsp, 0);
#if defined(WIN32)
	{
		DWORD bw;

		if (!fd || !WriteFile(fd, line, (DWORD)n, &bw, NULL) ||
		    bw != (DWORD)n)
			lwsl_err("%s: failed forwarding ext-ips to root\n",
				 __func__);
	}
#else
	/* far below PIPE_BUF, so the nonblocking write is all or nothing */
	if (fd < 0 || write(fd, line, n) != (ssize_t)n)
		lwsl_err("%s: failed forwarding ext-ips to root\n", __func__);
#endif
}

static int
smd_cb(void *opaque, lws_smd_class_t c, lws_usec_t ts, void *buf, size_t len)
{
	struct vhd *vhd = (struct vhd *)opaque;

	/* SMD delivers on tsi 0, the browsers are on any thread */

	if ((c & LWSSMDCL_CERTS) && buf) {
		char line[512];
		int n = monitor_acme_result_ui_line(buf, len, line, sizeof(line));

		/* what came of a forced reissue: every browser may be showing it */
		if (n > 0)
			monitor_ui_broadcast(vhd, line, (size_t)n);

		return 0;
	}

	if ((c & LWSSMDCL_NETWORK) && buf && (char *)strstr((const char *)buf, "\"ext-ips\"")) {
		char line[sizeof(vhd->ext_ips) + 48];
		int n;

		lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++ vhd */
		lws_strncpy(vhd->ext_ips, (const char *)buf, sizeof(vhd->ext_ips));
		lws_pthread_mutex_unlock(&vhd->lock); /* ------------------- vhd */

		monitor_ctl_forward_ext_ips(vhd);

		n = lws_snprintf(line, sizeof(line),
				 "{\"req\":\"extip_update\",\"data\":%s}\n",
				 vhd->ext_ips);
		if ((size_t)n < sizeof(line) - 1)
			monitor_ui_broadcast(vhd, line, (size_t)n);
	}
	return 0;
}

/* tsi 0 changes it, the connections on every thread look at it */

static int
monitor_root_active(struct vhd *vhd)
{
	int a;

	if (!vhd)
		return 0;

	lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++++++ vhd */
	a = vhd->root_process_active;
	lws_pthread_mutex_unlock(&vhd->lock); /* ----------------------- vhd */

	return a;
}

static void
monitor_root_set_active(struct vhd *vhd, int a)
{
	lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++++++ vhd */
	vhd->root_process_active = a;
	lws_pthread_mutex_unlock(&vhd->lock); /* ----------------------- vhd */
}

static void
lws_dht_dnssec_monitor_reap_cb(void *opaque, const struct lws_spawn_resource_us *res,
			       siginfo_t *si, int we_killed_him)
{
	struct vhd *vhd = (struct vhd *)opaque;

	lwsl_notice("%s: Spawned root monitor process terminated (killed: %d)\n", __func__, we_killed_him);

	if (!vhd)
		return;

	monitor_root_set_active(vhd, 0);
	/* lws_spawn_reap() already destroyed the lsp and NULLed our pointer */
	vhd->lsp = NULL;
}

struct parsed_config {
	struct vhd *vhd;
	char common_name[256];
	char email[256];
};

static const char * const config_paths[] = {
	"common-name",
	"email",
};

enum enum_config_paths {
	LEJP_CONF_COMMON_NAME,
	LEJP_CONF_EMAIL,
};

static signed char
cb_conf(struct lejp_ctx *ctx, char reason)
{
	struct parsed_config *pc = (struct parsed_config *)ctx->user;

	if (reason == LEJPCB_VAL_STR_END) {
		switch (ctx->path_match - 1) {
		case LEJP_CONF_COMMON_NAME:
			lws_strncpy(pc->common_name, ctx->buf, sizeof(pc->common_name));
			break;
		case LEJP_CONF_EMAIL:
			lws_strncpy(pc->email, ctx->buf, sizeof(pc->email));
			break;
		}
	}

	return 0;
}

static int
scan_dir_cb_fast(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct vhd *vhd = (struct vhd *)user;
	char filepath[1024];
	int fd;
	struct stat st;
	char *buf;
	struct parsed_config pc;
	struct lejp_ctx jctx;

	if (lde->type != LDOT_DIR)
		return 0;

	if (lde->name[0] == '.')
		return 0;

	lws_snprintf(filepath, sizeof(filepath), "%s/%s/conf.d/%s.json", dirpath, lde->name, lde->name);

	fd = open(filepath, O_RDONLY);
	if (fd < 0)
		return 0;

	if (fstat(fd, &st) < 0 || st.st_size == 0) {
		close(fd);
		return 0;
	}

	buf = malloc((size_t)st.st_size + 1);
	if (!buf) {
		close(fd);
		return 0;
	}

	if (read(fd, buf, (size_t)st.st_size) != st.st_size) {
		free(buf);
		close(fd);
		return 0;
	}
	buf[st.st_size] = '\0';
	close(fd);

	memset(&pc, 0, sizeof(pc));
	pc.vhd = vhd;
	lejp_construct(&jctx, cb_conf, &pc, config_paths, LWS_ARRAY_SIZE(config_paths));
	int m = lejp_parse(&jctx, (uint8_t *)buf, (int)st.st_size);
	lejp_destruct(&jctx);
	free(buf);

	if (m < 0 && m != LEJP_REJECT_UNKNOWN) {
		lwsl_err("%s: JSON decode failed for %s: %d\n", __func__, filepath, m);
		return 0;
	}

	if (pc.common_name[0]) {
		if ((char *)strchr(pc.common_name, '/') || (char *)strstr(pc.common_name, "..")) {
			lwsl_err("%s: Invalid common-name containing path traversal characters: %s\n", __func__, pc.common_name);
			return 0;
		}

		lwsl_info("%s: Parsed domain %s from %s\n", __func__, pc.common_name, filepath);

		/* Directory format requires <base_dir>/domains/<common_name>/ */
		char key_path[1024];

		/* Check ZSK */
		lws_snprintf(key_path, sizeof(key_path), "%s/domains/%s/%s.zsk.private.jwk", vhd->base_dir, pc.common_name, pc.common_name);
		int has_zsk = (access(key_path, F_OK) == 0);

		/* Check KSK */
		lws_snprintf(key_path, sizeof(key_path), "%s/domains/%s/%s.ksk.private.jwk", vhd->base_dir, pc.common_name, pc.common_name);
		int has_ksk = (access(key_path, F_OK) == 0);

		if (!has_zsk || !has_ksk) {
			lwsl_notice("%s: Missing keys for %s, automatically generating...\n", __func__, pc.common_name);
			char wd[512];
			lws_snprintf(wd, sizeof(wd), "%s/domains/%s", vhd->base_dir, pc.common_name);

			struct lws_dht_dnssec_keygen_args kargs;
			memset(&kargs, 0, sizeof(kargs));
			kargs.domain = pc.common_name;
			kargs.workdir = wd;

			/* Assume ES256 fallback if unspecified (or whatever dnssec module defaults to) */
			kargs.curve = "P-256";

			if (vhd->ops->keygen(vhd->context, &kargs))
				lwsl_err("%s: Failed to generate keys for %s\n", __func__, pc.common_name);
		}

		/* Check resign triggers */
		char input_path[1024];
		char output_path[1024];

		lws_snprintf(input_path, sizeof(input_path), "%s/domains/%s/%s.zone", vhd->base_dir, pc.common_name, pc.common_name);
		lws_snprintf(output_path, sizeof(output_path), "%s/domains/%s/%s.zone.signed", vhd->base_dir, pc.common_name, pc.common_name);

		char acme_path[1024];
		lws_snprintf(acme_path, sizeof(acme_path), "%s.acme", input_path);
		struct stat st_acme;
		int has_acme = (stat(acme_path, &st_acme) == 0);

		int needs_resign = 0, dyn = -1;
		struct stat st_in, st_out;
		char state_path[1100], ip4[64], ip6[64];

		/* what the zone's ${EXTIP4} / ${EXTIP6} were last signed as */
		lws_snprintf(state_path, sizeof(state_path), "%s.extip", output_path);

		if (stat(input_path, &st_in) == 0) {
			if (stat(output_path, &st_out) != 0) {
				/* output doesn't exist */
				lwsl_user("dnssec_monitor: %s does not exist! Triggering resign!\n", output_path);
				needs_resign = 1;
			} else {
				if (st_in.st_mtime > st_out.st_mtime) {
					/* unsigned zone is newer than signed zone */
					lwsl_user("dnssec-monitor: unsigned zone %s (mtime %lu) is newer than signed zone %s (mtime %lu)! Triggering resign!\n", input_path, (unsigned long)st_in.st_mtime, output_path, (unsigned long)st_out.st_mtime);
					needs_resign = 1;
				} else if (has_acme && st_acme.st_mtime > st_out.st_mtime) {
					lwsl_user("dnssec-monitor: .acme challenge file %s (mtime %lu) is newer than signed zone %s (mtime %lu)! Triggering resign!\n", acme_path, (unsigned long)st_acme.st_mtime, output_path, (unsigned long)st_out.st_mtime);
					needs_resign = 1;
				} else {
					lwsl_info("dnssec-monitor: unsigned zone %s (mtime %lu) is NOT newer than signed zone %s (mtime %lu), skipping resign.\n", input_path, (unsigned long)st_in.st_mtime, output_path, (unsigned long)st_out.st_mtime);
				}
			}

			/*
			 * The external addresses (or the IPv6 suffix) changed
			 * since the last walk: re-sign the zones using them
			 * whose signed copy has different values in it
			 */
			if (!needs_resign &&
			    vhd->extip_gen != vhd->extip_gen_scanned) {
				dyn = monitor_extip_zone_uses(input_path);
				if (dyn > 0) {
					monitor_extip_for_zone(vhd, dyn, state_path,
							       ip4, sizeof(ip4),
							       ip6, sizeof(ip6));
					if (!monitor_extip_signed_matches(state_path, ip4, ip6)) {
						lwsl_user("dnssec-monitor: %s was signed with other external addresses, triggering resign\n",
							  pc.common_name);
						needs_resign = 1;
					}
				}
			}
		} else {
			lwsl_info("%s: Missing domain %s base zone config, skipping resign\n", __func__, input_path);
		}

		if (needs_resign) {
			int missing;

			if (dyn < 0)
				dyn = monitor_extip_zone_uses(input_path);
			if (dyn < 0)
				dyn = 0;

			/*
			 * A family with no live address takes the one the
			 * zone was last signed with, so only a zone never
			 * signed with it can be missing one here
			 */
			monitor_extip_for_zone(vhd, dyn, state_path, ip4,
					       sizeof(ip4), ip6, sizeof(ip6));
			missing = ((dyn & MON_EXTIP_USES_4) && !ip4[0]) ||
				  ((dyn & MON_EXTIP_USES_6) && !ip6[0]);

			/*
			 * Signing now would drop those ${EXTIP4} / ${EXTIP6}
			 * records from the published zone: wait for the proxy
			 * to forward the DHT's findings.  A family the DHT
			 * never finds is left out as documented, but only
			 * after the other one has had time to settle, so a
			 * first signing does not briefly publish without it.
			 */
			if (missing && !vhd->extip4[0] && !vhd->extip6[0]) {
				lwsl_notice("%s: deferring %s until the external addresses are known\n",
					    __func__, pc.common_name);
				needs_resign = 0;
			} else if (missing &&
				   lws_now_usecs() - vhd->extip_since < MON_EXTIP_SETTLE_US) {
				lwsl_notice("%s: deferring %s while the external addresses settle\n",
					    __func__, pc.common_name);
				needs_resign = 0;
				vhd->extip_retry = 1;
			}
		}

		if (needs_resign) {
			char wd[512];
			lws_snprintf(wd, sizeof(wd), "%s/domains/%s", vhd->base_dir, pc.common_name);

			lwsl_user("%s: Signing zone for %s (EXTIP4 '%s', EXTIP6 '%s')\n", __func__,
				  pc.common_name, ip4, ip6);
			struct lws_dht_dnssec_signzone_args sargs;
			memset(&sargs, 0, sizeof(sargs));
			sargs.domain = pc.common_name;
			sargs.workdir = wd;
			sargs.certs_dir = vhd->acme_production ? "production" : "staging";
			sargs.sign_validity_duration = vhd->signature_duration;
			lws_strncpy(sargs.ipv4, ip4, sizeof(sargs.ipv4));
			lws_strncpy(sargs.ipv6, ip6, sizeof(sargs.ipv6));

			if (vhd->ops->signzone(vhd->context, &sargs)) {
				lwsl_user("%s: Failed signing zone for %s\n", __func__, pc.common_name);
				if (dyn)
					vhd->extip_retry = 1;
			} else {
				lwsl_user("%s: Successfully signed zone for %s\n", __func__, pc.common_name);
				if (!dyn)
					unlink(state_path);
				else if (monitor_extip_record(state_path, ip4, ip6))
					vhd->extip_retry = 1;
			}
		}
	}

	return 0;
}

static int
scan_dir_cb_expiry(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct vhd *vhd = (struct vhd *)user;
	char filepath[1024];
	int fd;
	struct stat st;
	char *buf;
	struct parsed_config pc;
	struct lejp_ctx jctx;

	if (lde->type != LDOT_DIR)
		return 0;

	if (lde->name[0] == '.')
		return 0;

	lws_snprintf(filepath, sizeof(filepath), "%s/%s/conf.d/%s.json", dirpath, lde->name, lde->name);

	fd = open(filepath, O_RDONLY);
	if (fd < 0)
		return 0;

	if (fstat(fd, &st) < 0 || st.st_size == 0) {
		close(fd);
		return 0;
	}

	buf = malloc((size_t)st.st_size + 1);
	if (!buf) {
		close(fd);
		return 0;
	}

	if (read(fd, buf, (size_t)st.st_size) != st.st_size) {
		free(buf);
		close(fd);
		return 0;
	}
	buf[st.st_size] = '\0';
	close(fd);

	memset(&pc, 0, sizeof(pc));
	pc.vhd = vhd;
	lejp_construct(&jctx, cb_conf, &pc, config_paths, LWS_ARRAY_SIZE(config_paths));
	int m = lejp_parse(&jctx, (uint8_t *)buf, (int)st.st_size);
	lejp_destruct(&jctx);
	free(buf);

	if (m < 0 && m != LEJP_REJECT_UNKNOWN)
		return 0;

	if (pc.common_name[0]) {
		if ((char *)strchr(pc.common_name, '/') || (char *)strstr(pc.common_name, ".."))
			return 0;

		char output_path[1024];

		lws_snprintf(output_path, sizeof(output_path), "%s/domains/%s/%s.zone.signed", vhd->base_dir, pc.common_name, pc.common_name);
		int fd = open(output_path, O_RDONLY);
		if (fd >= 0) {
			struct stat st_out;
			if (fstat(fd, &st_out) == 0) {
				time_t now = time(NULL);
				/* well before it runs out: a failed re-sign has days to be retried */
				if (now > st_out.st_mtime && (uint32_t)(now - st_out.st_mtime) >= vhd->signature_duration / 2) {
					lwsl_user("dnssec-monitor: signed zone %s is older than half its signature lifetime, triggering resign by unlinking!\n", output_path);
					unlink(output_path);
				}
			}
			close(fd);
		}
	}

	return 0;
}

/*
 * Everything under <base-dir>/domains is made by the root process, but the
 * lwsws process has to get into the domain directories too: it publishes
 * each domain's signed zone JWS to the DHT, and its ACME client reads the
 * domain's conf.d.  So what we create there gets the group lwsws runs as,
 * which it gave us in --uds-perms.  The private keys inside stay 0600.
 */

static void
monitor_share_fd(struct vhd *vhd, int fd)
{
	if (vhd->proxy_gid != (gid_t)-1 &&
	    fchown(fd, (uid_t)-1, vhd->proxy_gid))
		lwsl_warn("%s: fchown to gid %u failed: %d\n", __func__,
			  (unsigned int)vhd->proxy_gid, errno);
}

static int
monitor_mkdir_domain(struct vhd *vhd, const char *path)
{
	int fd;

	if (mkdir(path, 0750) < 0)
		/* an existing one keeps whatever the admin gave it */
		return errno != EEXIST;

	if (vhd->proxy_gid == (gid_t)-1)
		return 0;

	/*
	 * Whatever we give the group to must be the directory we just made,
	 * not something swapped in at that path since
	 */
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
	if (fd < 0) {
		lwsl_warn("%s: unable to open %s: %d\n", __func__, path, errno);
		return 0;
	}
	monitor_share_fd(vhd, fd);
	close(fd);

	return 0;
}

/*
 * Have the resign walk sign the domain's zone again, eg, to merge in or drop
 * an ACME dns-01 challenge.  The signed zone is made to look older than the
 * zone rather than removed, so the last good one stays until the new one is
 * made... signing can be deferred, eg, until the external addresses are
 * known, and there must not be no signed zone meanwhile
 */

static void
monitor_zone_needs_resign(struct vhd *vhd, const char *domain)
{
	struct timeval tv[2];
	char path[1024];

	lws_snprintf(path, sizeof(path), "%s/domains/%s/%s.zone.signed",
		     vhd->base_dir, domain, domain);

	memset(tv, 0, sizeof(tv));
	if (utimes(path, tv) && errno != ENOENT)
		lwsl_warn("%s: unable to mark %s stale: %d\n", __func__, path,
			  errno);
}

/*
 * One resign walk over every domain.  Once every zone has been checked
 * against the current external addresses, only a zone edit or a further
 * change of address makes them look again; a failed dynamic resign keeps
 * the whole generation pending, so it is retried on the next walk.
 */

static void
monitor_resign_walk(struct vhd *vhd)
{
	unsigned int gen = vhd->extip_gen;
	char scan_path[1024];

	lws_snprintf(scan_path, sizeof(scan_path), "%s/domains", vhd->base_dir);

	vhd->extip_retry = 0;
	lws_dir(scan_path, vhd, scan_dir_cb_fast);
	if (!vhd->extip_retry)
		vhd->extip_gen_scanned = gen;
}

#if defined(LWS_WITH_DIR)
static void
dir_notify_cb(const char *path, int is_file, void *user)
{
	struct vhd *vhd = (struct vhd *)user;

	lwsl_user("%s: Detected inotify filesystem change %s (file: %d), manually rescanning domains in %s\n", __func__, path, is_file, vhd->base_dir);

	monitor_resign_walk(vhd);
}
#endif

static int
parent_scan_dir_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct vhd *vhd = (struct vhd *)user;
	if (lde->type != LDOT_DIR || lde->name[0] == '.') return 0;

	char jws_path[1024];
	lws_snprintf(jws_path, sizeof(jws_path), "%s/domains/%s/%s.zone.signed.jws", vhd->base_dir, lde->name, lde->name);

	struct stat st_jws;
	int sr = stat(jws_path, &st_jws);

	if (sr && errno == EACCES && !vhd->initial_parent_scan_done)
		/* say it once, at startup, rather than every scan */
		lwsl_warn("%s: can't see into %s/domains/%s, so it can't be "
			  "published: it needs to be accessible to our group\n",
			  __func__, vhd->base_dir, lde->name);

	if (!sr) {
		int needs_pub = 1;
		struct pub_state *ps = NULL;

		lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->pub_states)) {
			struct pub_state *p = lws_container_of(d, struct pub_state, list);
			if (!strcmp(p->domain, lde->name)) {
				ps = p;
				if (st_jws.st_mtime <= ps->mtime)
					needs_pub = 0;
				break;
			}
		} lws_end_foreach_dll(d);

		if (needs_pub) {
			/*
			 * Including the JWS we find on the startup scan: we
			 * can't know it was published before, eg, if we were
			 * restarted before we got the chance, or could not see
			 * it.  The DHT ignores a zone it already has, since it
			 * only takes a validly signed one with a later serial
			 */
			lwsl_notice("%s: %s JWS for %s, publishing to the DHT\n",
				    __func__, vhd->initial_parent_scan_done ?
				    "New" : "Startup: existing", lde->name);
			if (vhd->ops && vhd->ops->publish_jws)
				vhd->ops->publish_jws(vhd->vhost, jws_path);

			if (!ps) {
				ps = calloc(1, sizeof(*ps));
				if (ps) {
					lws_strncpy(ps->domain, lde->name, sizeof(ps->domain));
					lws_dll2_add_tail(&ps->list, &vhd->pub_states);
				}
			}
			if (ps)
				ps->mtime = st_jws.st_mtime;
		}
	}
	return 0;
}

static void
parent_dnssec_monitor_timer_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd *vhd = lws_container_of(sul, struct vhd, sul_timer);
	char scan_path[1024];

	// lwsl_notice("%s: Parent timer fired!\n", __func__);

	lws_snprintf(scan_path, sizeof(scan_path), "%s/domains", vhd->base_dir);
	lws_dir(scan_path, vhd, parent_scan_dir_cb);
	vhd->initial_parent_scan_done = 1;
	lws_sul_schedule(vhd->context, 0, &vhd->sul_timer, parent_dnssec_monitor_timer_cb, 5 * LWS_US_PER_SEC);
}

static void
dnssec_monitor_expiry_timer_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd *vhd = lws_container_of(sul, struct vhd, sul_timer);
	char scan_path[1024];

	// lwsl_notice("%s: Expiry timer fired!\n", __func__);

	lws_snprintf(scan_path, sizeof(scan_path), "%s/domains", vhd->base_dir);
	lws_dir(scan_path, vhd, scan_dir_cb_expiry);

	lws_sul_schedule(vhd->context, 0, &vhd->sul_timer, dnssec_monitor_expiry_timer_cb, 4 * 3600 * LWS_US_PER_SEC);
}

static void
dnssec_monitor_fast_timer_cb(lws_sorted_usec_list_t *sul);

static void
refresh_acme_production(struct vhd *vhd)
{
	char d_path[256], buf[1024];
	struct stat st;
	int fd;
	ssize_t n;

	lws_snprintf(d_path, sizeof(d_path), "%s/acme_config.json", vhd->base_dir);
	fd = open(d_path, O_RDONLY);
	if (fd < 0)
		return; /* keep current setting */

	if (fstat(fd, &st) || st.st_size <= 0 ||
	    (size_t)st.st_size >= sizeof(buf) ||
	    (n = read(fd, buf, (size_t)st.st_size)) != (ssize_t)st.st_size) {
		close(fd);
		return;
	}
	buf[n] = '\0';
	close(fd);

	vhd->acme_production = ((char *)strstr(buf, "\"production\": true") ||
				 (char *)strstr(buf, "\"production\":true")) ? 1 : 0;
}

static void
dnssec_monitor_fast_timer_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd *vhd = lws_container_of(sul, struct vhd, sul_fast_timer);

	refresh_acme_production(vhd);

	monitor_resign_walk(vhd);

	lws_sul_schedule(vhd->context, 0, &vhd->sul_fast_timer, dnssec_monitor_fast_timer_cb, 5 * LWS_US_PER_SEC);
}


#include <sys/stat.h>
#include <dirent.h>

/*
 * A raw file snippet is only interpolated into a response as a JSON value if
 * the whole of it is one complete, well-formed JSON value; otherwise a corrupt
 * or hostile file could break the response envelope, or slip extra members in
 * behind the value it appears to be.  Returns 1 if buf parses cleanly.
 *
 * lejp_parse() returns LEJP_CONTINUE (-1) for input that merely stopped early,
 * some other negative LEJP_REJECT_... for input it would not accept (including
 * LEJP_REJECT_UNKNOWN, which means it gave up on an overlong path rather than
 * that the rest of the buffer is good), and otherwise the number of bytes of
 * the buffer it did not need.  So only a nonnegative return whose leftover is
 * pure whitespace means the buffer is exactly one JSON value.
 */
static signed char
json_snippet_lejp_cb(struct lejp_ctx *ctx, char reason)
{
	(void)ctx;
	(void)reason;

	return 0;
}

static int
json_snippet_valid(const char *buf)
{
	struct lejp_ctx jctx;
	size_t len = strlen(buf);
	int n;

	lejp_construct(&jctx, json_snippet_lejp_cb, NULL, NULL, 0);
	n = lejp_parse(&jctx, (const uint8_t *)buf, (int)len);
	lejp_destruct(&jctx);

	if (n < 0)
		return 0;

	while (n > 0) {
		char c = buf[len - (size_t)n];

		if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
			return 0;
		n--;
	}

	return 1;
}

/*
 * Responses are newline-framed all the way from the root process to the
 * browser, so a snippet spliced in from a pretty-printed file must not carry
 * the frame delimiter with it.  Whitespace between JSON tokens is
 * insignificant, so folding it to spaces does not change what it means.
 */
static void
json_snippet_flatten(char *buf)
{
	while (*buf) {
		if (*buf == '\n' || *buf == '\r')
			*buf = ' ';
		buf++;
	}
}

static const char * const monitor_req_paths[] = {
	"req",
	"domain",
	"subdomain",
	"email",
	"organization",
	"directory_url",
	"zone",
	"jwt",
	"suffix",
	"port",
	"enabled",
	"production",
	"country",
	"state",
	"locality",
	"profile",
	"key_type",
	"sign_validity_days",
	"cursor",
	"ip4",
	"ip6"
};

enum enum_req_paths {
	LRP_REQ,
	LRP_DOMAIN,
	LRP_SUBDOMAIN,
	LRP_EMAIL,
	LRP_ORG,
	LRP_DIR_URL,
	LRP_ZONE,
	LRP_JWT,
	LRP_SUFFIX,
	LRP_PORT,
	LRP_ENABLED,
	LRP_PRODUCTION,
	LRP_COUNTRY,
	LRP_STATE,
	LRP_LOCALITY,
	LRP_PROFILE,
	LRP_KEY_TYPE,
	LRP_SIGN_VALIDITY_DAYS,
	LRP_CURSOR,
	LRP_IP4,
	LRP_IP6
};

static signed char
monitor_req_cb(struct lejp_ctx *ctx, char reason)
{
	struct monitor_req_args *a = (struct monitor_req_args *)ctx->user;

	if (reason == LEJPCB_VAL_NUM_INT) {
		if (ctx->path_match - 1 == LRP_PORT) {
			a->port = atoi(ctx->buf);
		}
		if (ctx->path_match - 1 == LRP_SIGN_VALIDITY_DAYS) {
			a->sign_validity_days = atoi(ctx->buf);
		}
		if (ctx->path_match - 1 == LRP_CURSOR) {
			a->cursor = atoi(ctx->buf);
		}
	}

	if (reason == LEJPCB_VAL_TRUE) {
		if (ctx->path_match - 1 == LRP_ENABLED) a->enabled = 1;
		if (ctx->path_match - 1 == LRP_PRODUCTION) a->production = 1;
	}

	if (reason == LEJPCB_VAL_FALSE) {
		if (ctx->path_match - 1 == LRP_ENABLED) a->enabled = 0;
		if (ctx->path_match - 1 == LRP_PRODUCTION) a->production = 0;
	}

	if (reason == LEJPCB_VAL_STR_START) {
		if (ctx->path_match - 1 == LRP_ZONE) {
			a->zone_len = 0;
		}
	}

	if (reason == LEJPCB_VAL_STR_CHUNK || reason == LEJPCB_VAL_STR_END) {
		switch (ctx->path_match - 1) {
		case LRP_REQ:
			lws_strncpy(a->req, ctx->buf, sizeof(a->req));
			break;
		case LRP_DOMAIN:
			lws_strncpy(a->domain, ctx->buf, sizeof(a->domain));
			break;
		case LRP_SUBDOMAIN:
			lws_strncpy(a->subdomain, ctx->buf, sizeof(a->subdomain));
			break;
		case LRP_EMAIL:
			lws_strncpy(a->email, ctx->buf, sizeof(a->email));
			break;
		case LRP_ORG:
			lws_strncpy(a->organization, ctx->buf, sizeof(a->organization));
			break;
		case LRP_DIR_URL:
			lws_strncpy(a->directory_url, ctx->buf, sizeof(a->directory_url));
			break;
		case LRP_ZONE:
			if (!a->zone_buf) {
				a->zone_alloc = 8192;
				a->zone_buf = malloc((size_t)a->zone_alloc);
				if (!a->zone_buf) return -1;
			}
			/*
			 * Bounded growth: a peer sending an arbitrarily
			 * large "zone" string must not drive unbounded
			 * allocation.  128 KiB covers the largest legit
			 * payload (whole zones) with wide margin.
			 */
			if (a->zone_len + ctx->npos > 128 * 1024) {
				lwsl_notice("%s: Oversized zone string rejected\n", __func__);
				return -1;
			}
			if (a->zone_len + ctx->npos >= a->zone_alloc) {
				a->zone_alloc *= 2;
				char *nb = realloc(a->zone_buf, (size_t)a->zone_alloc);
				if (!nb) return -1;
				a->zone_buf = nb;
			}
			memcpy(a->zone_buf + a->zone_len, ctx->buf, ctx->npos);
			a->zone_len += ctx->npos;
			if (reason == LEJPCB_VAL_STR_END) {
				a->zone_buf[a->zone_len] = '\0';
			}
			break;
		case LRP_JWT:
			lws_strncpy(a->jwt, ctx->buf, sizeof(a->jwt));
			break;
		case LRP_SUFFIX:
			lws_strncpy(a->suffix, ctx->buf, sizeof(a->suffix));
			break;
		case LRP_COUNTRY:
			lws_strncpy(a->country, ctx->buf, sizeof(a->country));
			break;
		case LRP_STATE:
			lws_strncpy(a->state, ctx->buf, sizeof(a->state));
			break;
		case LRP_LOCALITY:
			lws_strncpy(a->locality, ctx->buf, sizeof(a->locality));
			break;
		case LRP_PROFILE:
			lws_strncpy(a->profile, ctx->buf, sizeof(a->profile));
			break;
		case LRP_KEY_TYPE:
			lws_strncpy(a->key_type, ctx->buf, sizeof(a->key_type));
			break;
		case LRP_IP4:
			lws_strncpy(a->ip4, ctx->buf, sizeof(a->ip4));
			break;
		case LRP_IP6:
			lws_strncpy(a->ip6, ctx->buf, sizeof(a->ip6));
			break;
		}
	}

	return 0;
}

/*
 * How long the zones we sign are valid for: the sign_validity_days the UI
 * keeps in <base-dir>/acme_config.json, else the signature-duration pvo
 * (seconds), else LWS_AUTH_DNS_SIGN_VALIDITY_DEFAULT_SECS.  The root process,
 * which signs and re-signs, and the proxy both work it out this way, so a
 * root process started afresh doesn't sign for some other period until the
 * UI next saves its settings.  A value out of range is ignored: too short
 * and the 4-hourly expiry scan can't re-sign in time, too long and old
 * versions of the zone stay acceptable for that long (G-532).
 */

static void
monitor_sign_validity_load(struct vhd *vhd,
			   const struct lws_protocol_vhost_options *pvos)
{
	const struct lws_protocol_vhost_options *pvo;
	struct monitor_req_args a;
	struct lejp_ctx jctx;
	char d_path[1024], buf[4096];
	ssize_t n;
	int fd;

	vhd->signature_duration = LWS_AUTH_DNS_SIGN_VALIDITY_DEFAULT_SECS;

	pvo = lws_pvo_search(pvos, "signature-duration");
	if (pvo) {
		long secs = atol(pvo->value);

		if (secs >= MON_SIGN_VALIDITY_MIN_SECS &&
		    secs <= MON_SIGN_VALIDITY_MAX_DAYS * 24 * 3600)
			vhd->signature_duration = (uint32_t)secs;
		else
			lwsl_warn("%s: ignoring signature-duration %s, not %d - "
				  "%d s\n", __func__, pvo->value,
				  MON_SIGN_VALIDITY_MIN_SECS,
				  MON_SIGN_VALIDITY_MAX_DAYS * 24 * 3600);
	}

	if (!vhd->base_dir)
		return;

	lws_snprintf(d_path, sizeof(d_path), "%s/acme_config.json",
		     vhd->base_dir);
	fd = open(d_path, O_RDONLY);
	if (fd < 0)
		return;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return;

	memset(&a, 0, sizeof(a));
	lejp_construct(&jctx, monitor_req_cb, &a, monitor_req_paths,
		       LWS_ARRAY_SIZE(monitor_req_paths));
	lejp_parse(&jctx, (uint8_t *)buf, (int)n);
	lejp_destruct(&jctx);
	free(a.zone_buf);

	if (a.sign_validity_days >= 1 &&
	    a.sign_validity_days <= MON_SIGN_VALIDITY_MAX_DAYS)
		vhd->signature_duration =
				(uint32_t)a.sign_validity_days * 24 * 3600;
}


#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

static char *
read_file(const char *path)
{
	int fd = open(path, O_RDONLY);
	struct stat st;
	char *buf = NULL;

	if (fd < 0)
		return NULL;

	if (!fstat(fd, &st)) {
		buf = malloc((size_t)st.st_size + 1);
		if (buf) {
			if (read(fd, buf, (size_t)st.st_size) != st.st_size) {
				free(buf);
				buf = NULL;
			} else {
				buf[st.st_size] = '\0';
			}
		}
	}
	close(fd);

	return buf;
}

static int
write_pem(const char *path, const char *type, const uint8_t *der, size_t der_len)
{
	char *b64;
	size_t b64_len = (size_t)lws_base64_size((int)der_len) + 1;
	int fd, n;
	size_t pos = 0, len;
	char hdr[128];

	b64 = malloc(b64_len);
	if (!b64)
		return 1;

	lws_b64_encode_string((const char *)der, (int)der_len, b64, (int)b64_len);
	len = strlen(b64);

	fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	if (fd < 0) {
		free(b64);
		return 1;
	}

	n = lws_snprintf(hdr, sizeof(hdr), "-----BEGIN %s-----\n", type);
	if (write(fd, hdr, (size_t)n) != n) goto bail;

	while (pos < len) {
		size_t chunk = len - pos > 64 ? 64 : len - pos;
		if (write(fd, b64 + pos, chunk) != (ssize_t)chunk) goto bail;
		if (write(fd, "\n", 1) != 1) goto bail;
		pos += chunk;
	}

	n = lws_snprintf(hdr, sizeof(hdr), "-----END %s-----\n", type);
	if (write(fd, hdr, (size_t)n) != n) goto bail;

	close(fd);
	free(b64);
	return 0;

bail:
	close(fd);
	free(b64);
	return 1;
}

static int
generate_cert_internal(struct vhd *vhd, const char *cn, const char *out_crt, const char *out_key,
		      const char *ca_crt_path, const char *ca_key_path, int is_ca, int is_server)
{
	struct lws_x509_cert_gen_info info;
	uint8_t *cert_buf = NULL, *key_buf = NULL;
	size_t cert_len = 0, key_len = 0;
	char *ca_crt_pem = NULL, *ca_key_pem = NULL;
	int ret = 1;

	memset(&info, 0, sizeof(info));
	info.san = cn;
	info.curve_name = "P-384"; /* ECDSA P-384 for Distribution PKI */
	info.is_ca = is_ca;
	info.is_server = is_server;
	info.validity_days = 10950; /* 30 years */

	if (!is_ca && ca_crt_path && ca_key_path) {
		ca_crt_pem = read_file(ca_crt_path);
		ca_key_pem = read_file(ca_key_path);
		if (!ca_crt_pem || !ca_key_pem) {
			lwsl_err("%s: failed to read CA cert or key\n", __func__);
			goto bail;
		}
		info.ca_cert_pem = ca_crt_pem;
		info.ca_key_pem = ca_key_pem;
	}

	if (lws_x509_create_cert(vhd->context, &cert_buf, &cert_len, &key_buf, &key_len, &info)) {
		lwsl_err("%s: failed to create cert\n", __func__);
		goto bail;
	}

	if (write_pem(out_crt, "CERTIFICATE", cert_buf, cert_len)) {
		lwsl_err("%s: failed to write cert\n", __func__);
		goto bail;
	}

	if (write_pem(out_key, "EC PRIVATE KEY", key_buf, key_len)) {
		lwsl_err("%s: failed to write key\n", __func__);
		goto bail;
	}

	ret = 0;

bail:
	if (ca_crt_pem) free(ca_crt_pem);
	if (ca_key_pem) free(ca_key_pem);
	if (cert_buf) free(cert_buf);
	if (key_buf) free(key_buf);

	return ret;
}

static void
generate_dist_pki(struct vhd *vhd)
{
	char path_crt[1024], path_key[1024], path_dir[1024];

	lws_snprintf(path_dir, sizeof(path_dir), "%s/pki", vhd->base_dir);
	if (mkdir(path_dir, 0700) < 0 && errno != EEXIST)
		lwsl_notice("%s: Failed to create pki dir\n", __func__);

	lws_snprintf(path_crt, sizeof(path_crt), "%s/pki/distribution-ca.crt", vhd->base_dir);
	lws_snprintf(path_key, sizeof(path_key), "%s/pki/distribution-ca.key", vhd->base_dir);

	if (access(path_crt, F_OK) != 0) {
		lwsl_notice("%s: Generating Distribution CA\n", __func__);
		generate_cert_internal(vhd, "dnssec-monitor-distribution-ca", path_crt, path_key, NULL, NULL, 1, 0);
	}
}

static void
generate_dist_server_cert(struct vhd *vhd, const char *domain)
{
	char path_crt[1024], path_key[1024], path_dir[1024];
	char ca_crt[1024], ca_key[1024];

	lws_snprintf(path_dir, sizeof(path_dir), "%s/pki", vhd->base_dir);
	if (mkdir(path_dir, 0700) < 0 && errno != EEXIST)
		lwsl_notice("%s: Failed to create pki dir\n", __func__);

	lws_snprintf(path_crt, sizeof(path_crt), "%s/pki/distribution-server-%s.crt", vhd->base_dir, domain);
	lws_snprintf(path_key, sizeof(path_key), "%s/pki/distribution-server-%s.key", vhd->base_dir, domain);

	if (access(path_crt, F_OK) == 0) return;

	lws_snprintf(ca_crt, sizeof(ca_crt), "%s/pki/distribution-ca.crt", vhd->base_dir);
	lws_snprintf(ca_key, sizeof(ca_key), "%s/pki/distribution-ca.key", vhd->base_dir);

	lwsl_notice("%s: Generating Distribution Server Cert for %s (CN=%s)\n", __func__, domain, domain);
	generate_cert_internal(vhd, domain, path_crt, path_key, ca_crt, ca_key, 0, 1);
}

static void
generate_client_cert(struct vhd *vhd, const char *domain, const char *subdomain)
{
	char path_dir[1024], path_crt[1024], path_key[1024];
	char ca_crt[1024], ca_key[1024];

	lws_snprintf(path_dir, sizeof(path_dir), "%s/domains/%s/dist-client", vhd->base_dir, domain);
	if (mkdir(path_dir, 0700) < 0 && errno != EEXIST)
		lwsl_notice("%s: Failed to create dist-client dir\n", __func__);

	lws_snprintf(path_crt, sizeof(path_crt), "%s/distribution-client-%s.crt", path_dir, subdomain);
	lws_snprintf(path_key, sizeof(path_key), "%s/distribution-client-%s.key", path_dir, subdomain);

	if (access(path_crt, F_OK) == 0) return;

	lws_snprintf(ca_crt, sizeof(ca_crt), "%s/pki/distribution-ca.crt", vhd->base_dir);
	lws_snprintf(ca_key, sizeof(ca_key), "%s/pki/distribution-ca.key", vhd->base_dir);

	lwsl_notice("%s: Generating Client Cert for %s\n", __func__, subdomain);
	generate_cert_internal(vhd, subdomain, path_crt, path_key, ca_crt, ca_key, 0, 0);
}

static int
reset_dist_client_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	char path[1024];
	if (lde->type == LDOT_DIR && lde->name[0] != '.') {
		/* a truncated path names something else: never rm -rf it */
		if (lws_snprintf(path, sizeof(path), "%s/%s/dist-client",
				 dirpath, lde->name) >= (int)sizeof(path))
			return 0;
		lws_dir(path, NULL, lws_dir_rm_rf_cb);
		rmdir(path);
	}
	return 0;
}

static void
handle_req_reset_dist_pki(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[1024];
	char domain[256] = "";
	int fd;

	lws_snprintf(path, sizeof(path), "%s/pki", vhd->base_dir);
	lwsl_notice("%s: Wiping and regenerating PKI at %s\n", __func__, path);
	lws_dir(path, NULL, lws_dir_rm_rf_cb);
	rmdir(path);

	lws_snprintf(path, sizeof(path), "%s/domains", vhd->base_dir);
	lws_dir(path, NULL, reset_dist_client_cb);

	generate_dist_pki(vhd);

	lws_snprintf(path, sizeof(path), "%s/dist_server_domain.txt", vhd->base_dir);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		ssize_t n = read(fd, domain, sizeof(domain) - 1);
		if (n < 0) n = 0;
		domain[n] = '\0';
		if (n > 0) {
			char *nl = (char *)strchr(domain, '\n');
			if (nl) *nl = '\0';
		}
		close(fd);
	}

	if (domain[0]) {
		char path_crt[1024], path_key[1024];
		generate_dist_server_cert(vhd, domain);
		lws_snprintf(path_crt, sizeof(path_crt), "%s/pki/distribution-server-%s.crt", vhd->base_dir, domain);
		lws_snprintf(path_key, sizeof(path_key), "%s/pki/distribution-server-%s.key", vhd->base_dir, domain);
		lws_tls_cert_updated(vhd->context, path_crt, path_key, NULL, 0, NULL, 0);
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_status(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"status\",\"status\":\"ok\"}\n");
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_domains(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[1024];
	DIR *d;
	struct dirent *de;

	lws_snprintf(path, sizeof(path), "%s/domains", vhd->base_dir);
	d = opendir(path);
	if (!d) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_domains\",\"status\":\"error\",\"msg\":\"Cannot open base_dir\"}\n");
	} else {
		int first = 1;
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_domains\",\"status\":\"ok\",\"domains\":[");
		while ((de = readdir(d))) {
			if (de->d_name[0] == '.')
				continue;
			if (de->d_type == DT_DIR || de->d_type == DT_UNKNOWN) {
				char whois_path[1024], whois_buf[LWS_WHOIS_CANON_MAX];
				char whois_canon[LWS_WHOIS_CANON_MAX + 1] = "{}";
				char dns_path[1024], dns_buf[1024] = "{}";
				char ksk_path[1024];
				struct lws_auth_dns_key_records kr;
				char esc_name[MON_ESC_DOMAIN_SZ], esc_ds[MON_ESC_FIELD_SZ];
				struct lws_jwk ksk;
				char disabled_path[1024];
				int acme_enabled = 1;
				int fd;

				lws_snprintf(whois_path, sizeof(whois_path), "%s/domains/%s/whois.json", vhd->base_dir, de->d_name);
				if ((fd = open(whois_path, O_RDONLY)) >= 0) {
					ssize_t nw = read(fd, whois_buf, sizeof(whois_buf) - 1);
					close(fd);
					/*
					 * The file content is untrusted: embed
					 * only its canonicalized form, falling
					 * back to the empty object
					 */
					if (nw > 0) {
						whois_buf[nw] = '\0';
						if (lws_whois_json_purify(whois_canon,
									  sizeof(whois_canon),
									  whois_buf, (size_t)nw,
									  NULL) < 0)
							strcpy(whois_canon, "{}");
					}
				}

				lws_snprintf(dns_path, sizeof(dns_path), "%s/domains/%s/dns_state.json", vhd->base_dir, de->d_name);
				if ((fd = open(dns_path, O_RDONLY)) >= 0) {
					ssize_t nw = read(fd, dns_buf, sizeof(dns_buf) - 1);
					close(fd);
					/*
					 * A file that exactly filled the buffer
					 * was truncated by the read, so it can
					 * only be a partial value
					 */
					if (nw > 0 && (size_t)nw < sizeof(dns_buf) - 1)
						dns_buf[nw] = '\0';
					else
						lws_strncpy(dns_buf, "{}", sizeof(dns_buf));
				}

				/*
				 * The KSK's DS, exactly as the signer logs it, for
				 * the registrar.  It is public, but only we can read
				 * the key file
				 */
				memset(&kr, 0, sizeof(kr));
				lws_snprintf(ksk_path, sizeof(ksk_path), "%s/domains/%s/%s.ksk.private.jwk", vhd->base_dir, de->d_name, de->d_name);
				if (!lws_jwk_load(&ksk, ksk_path, NULL, NULL)) {
					if (lws_auth_dns_key_records(&ksk, de->d_name, 257, &kr))
						memset(&kr, 0, sizeof(kr));
					lws_jwk_destroy(&ksk);
				}

				lws_snprintf(disabled_path, sizeof(disabled_path), "%s/domains/%s/acme_disabled", vhd->base_dir, de->d_name);
				if (access(disabled_path, F_OK) == 0)
					acme_enabled = 0;

				if (dns_buf[0] && json_snippet_valid(dns_buf))
					json_snippet_flatten(dns_buf);
				else
					lws_strncpy(dns_buf, "{}", sizeof(dns_buf));

				if (!first) tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), ",");
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx),
					"{\"name\":\"%s\",\"whois\":%s,\"dns\":%s,\"local_ds\":\"%s\",\"ksk_alg\":%u,\"acme_enabled\":%s}",
					json_escape(esc_name, sizeof(esc_name), de->d_name),
					whois_canon,
					dns_buf,
					json_escape(esc_ds, sizeof(esc_ds), kr.ds),
					kr.alg,
					acme_enabled ? "true" : "false");
				first = 0;
			}
		}
		closedir(d);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "]}\n");
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_create_domain(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];
	int r = 0;

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s", vhd->base_dir, a->domain);
	if (monitor_mkdir_domain(vhd, d_path)) {
		lwsl_notice("%s: Failed to create domain dir\n", __func__);
		r = -1;
	}

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d", vhd->base_dir, a->domain);
	if (monitor_mkdir_domain(vhd, d_path)) {
		lwsl_notice("%s: Failed to create conf.d dir\n", __func__);
		r = -1;
	}

	if (r) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Failed making dirs\"}\n", a->req);
	} else {
		char buf[1024];
		int fd, n;

		/*
		 * Create minimal json... but creating a domain that already
		 * exists must not wipe out its config or zone
		 */
		lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d/%s.json", vhd->base_dir, a->domain, a->domain);
		fd = open(d_path, O_CREAT | O_WRONLY | O_EXCL, 0640);
		if (fd >= 0) {
			monitor_share_fd(vhd, fd);
			n = lws_snprintf(buf, sizeof(buf), "{\n  \"common-name\": \"%s\"\n}\n", a->domain);
			if (write(fd, buf, (size_t)n) < 0) {
				lwsl_err("%s: Failed to write conf.d\n", __func__);
			}
			close(fd);
		}

		/*
		 * Touch empty zone: the UI offers a starter zone for it, but
		 * nothing is signed and published until the user saves one
		 */
		lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/%s.zone", vhd->base_dir, a->domain, a->domain);
		fd = open(d_path, O_CREAT | O_WRONLY | O_EXCL, 0600);
		if (fd >= 0) close(fd);

		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_delete_domain(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s", vhd->base_dir, a->domain);
	lws_dir(d_path, NULL, lws_dir_rm_rf_cb);
	rmdir(d_path);

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_zone(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/%s.zone", vhd->base_dir, a->domain, a->domain);
	int fd = open(d_path, O_RDONLY);
	if (fd >= 0) {
		struct stat st;
		if (!fstat(fd, &st) && st.st_size >= 0) {
			size_t sz = (size_t)st.st_size;
			char *z = malloc(sz + 1);
			if (z) {
				if (read(fd, z, sz) == (ssize_t)sz) {
					z[sz] = '\0';
					tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"zone\":\"", a->req);
					for (size_t i = 0; i < sz; i++) {
						if (tx >= tx_end - 6) break;
						if (z[i] == '\n') { *tx++ = '\\'; *tx++ = 'n'; }
						else if (z[i] == '\r') { *tx++ = '\\'; *tx++ = 'r'; }
						else if (z[i] == '"') { *tx++ = '\\'; *tx++ = '"'; }
						else if (z[i] == '\\') { *tx++ = '\\'; *tx++ = '\\'; }
						else if (z[i] == '\t') { *tx++ = '\\'; *tx++ = 't'; }
						else *tx++ = z[i];
					}
					tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\"}\n");
				}
				free(z);
			}
		}
		close(fd);
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Zone missing\"}\n", a->req);
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_ipv6_suffix(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char suffix[64];
	char esc_suffix[MON_ESC_FIELD_SZ];

	monitor_extip_suffix(vhd, suffix, sizeof(suffix));

	/*
	 * The stored file is only as trustworthy as whoever can write it, so
	 * escape it on the way out as well as validating it on the way in
	 */
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"suffix\":\"%s\"}\n", a->req,
			   json_escape(esc_suffix, sizeof(esc_suffix), suffix));
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_set_ipv6_suffix(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[1024];

	lws_snprintf(path, sizeof(path), "%s/domains/ipv6_suffix.txt", vhd->base_dir);
	if (!a->suffix[0]) {
		unlink(path);
	} else {
		int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
		if (fd < 0 && errno == EACCES) {
			lws_snprintf(path, sizeof(path), "%s/domains/ipv6_suffix.txt", vhd->base_dir);
			fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
		}
		if (fd >= 0) {
			if (write(fd, a->suffix, strlen(a->suffix)) < 0) {
				lwsl_err("%s: Failed writing suffix\n", __func__);
			}
			close(fd);
		} else {
			lwsl_err("%s: Failed to open %s for suffix write (errno=%d)\n", __func__, path, errno);
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Failed to write configuration\"}\n", a->req);
			goto done;
		}
	}
	/* zones using ${EXTIP6} are re-checked against the new suffix */
	vhd->extip_gen++;

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * The signer and the authoritative DNS server qualify a relative owner name
 * by appending $ORIGIN, and decide a name is already absolute by its
 * trailing root dot.  An origin that is itself missing that dot is therefore
 * appended to names that already end in it, and the zone signs and NSEC3
 * hashes as "x.example.com.example.com".
 *
 * So the zone text the UI hands us is normalised on the way in: every
 * $ORIGIN gets its trailing dot, and its value has to be a DNS hostname.
 *
 * Returns a normalised copy for the caller to free, with its length in
 * \p olen, or NULL if the zone carries an $ORIGIN we will not store.
 */

/* bounded append into the normalised copy: refuse rather than overrun */
static int
zn_put(char **o, size_t *rem, const void *src, size_t l)
{
	if (*rem <= l)
		return 1;

	memcpy(*o, src, l);
	*o += l;
	*rem -= l;

	return 0;
}

static char *
zone_normalise_origin(const char *in, size_t len, size_t *olen)
{
	size_t n, alloc = len + 2, rem, left = len;
	const char *p = in;
	char *out, *o;

	/* worst case, one $ORIGIN line each gaining one dot */

	for (n = 0; n < len; n++)
		if (in[n] == '\n')
			alloc++;

	out = malloc(alloc);
	if (!out)
		return NULL;

	o = out;
	rem = alloc; /* output space left, including the NUL */

	while (left) {
		const char *le = memchr(p, '\n', left);
		size_t ll = le ? lws_ptr_diff_size_t(le, p) : left;

		/* end of this line's text, never past the input */
		le = p + ll;

		if (ll > 8 && !strncmp(p, "$ORIGIN", 7) &&
		    (p[7] == ' ' || p[7] == '\t')) {
			const char *v = p + 7, *ve;
			char origin[256];
			size_t vl;

			while (v < le && (*v == ' ' || *v == '\t'))
				v++;

			ve = v;
			while (ve < le && *ve != ' ' && *ve != '\t' &&
			       *ve != '\r' && *ve != ';')
				ve++;

			vl = lws_ptr_diff_size_t(ve, v);
			if (!vl || vl > sizeof(origin) - 2)
				goto bad;

			memcpy(origin, v, vl);
			origin[vl] = '\0';

			if (!lws_dht_valid_domain_name(origin))
				goto bad;

			if (origin[vl - 1] != '.')
				origin[vl++] = '.';

			if (zn_put(&o, &rem, "$ORIGIN ", 8) ||
			    zn_put(&o, &rem, origin, vl) ||
			    /* keep anything that followed it, eg a comment */
			    zn_put(&o, &rem, ve, lws_ptr_diff_size_t(le, ve)))
				goto bad;
		} else
			if (zn_put(&o, &rem, p, ll))
				goto bad;

		p += ll;
		left -= ll;

		if (left) {
			/* the newline we stopped at */
			if (zn_put(&o, &rem, "\n", 1))
				goto bad;
			p++;
			left--;
		}
	}

	*o = '\0';
	*olen = lws_ptr_diff_size_t(o, out);

	return out;

bad:
	free(out);

	return NULL;
}

/*
 * A save we could not make is logged here, and the requester gets the path
 * and the errno too, since it's the requester's log the admin is likely to
 * be looking at.  Returns the length added at \p tx.
 */
static int
monitor_reply_save_err(char *tx, char *tx_end, const char *req,
		       const char *what, const char *path, int en)
{
	char esc[1024 + 64];

	lwsl_err("%s: %s: %s %s: %s (errno %d)\n", __func__, req, what, path,
		 strerror(en), en);

	lws_json_purify(esc, path, (int)sizeof(esc), NULL);

	return lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx),
			    "{\"req\":\"%s\",\"status\":\"error\",\"msg\":"
			    "\"%s %s: %s (errno %d)\"}\n", req, what, esc,
			    strerror(en), en);
}

static void
handle_req_update_zone(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];
	char *zbuf = NULL;
	size_t zlen = 0;
	ssize_t w;
	int fd;

	if (!a->zone_buf || a->zone_len < 0) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing zone\"}\n", a->req);
		goto done;
	}

	zbuf = zone_normalise_origin(a->zone_buf, (size_t)a->zone_len, &zlen);
	if (!zbuf) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Invalid $ORIGIN\"}\n", a->req);
		goto done;
	}

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/%s.zone", vhd->base_dir, a->domain, a->domain);
	fd = open(d_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	if (fd >= 0) {
		w = write(fd, zbuf, zlen);
		if (w == (ssize_t)zlen) {
			/*
			 * Not unlinked: the signing bumps the serial on from
			 * the signed zone's, since the editor may have sent
			 * the serial it loaded, which signings since have
			 * passed
			 */
			lwsl_user("%s: zone of %s saved, resigning\n", __func__,
				  a->domain);
			fsync(fd);
			monitor_zone_needs_resign(vhd, a->domain);

			/* Immediately trigger the fast timer to sign, and the parent timer to publish */
			lws_sul_schedule(vhd->context, 0, &vhd->sul_fast_timer, dnssec_monitor_fast_timer_cb, 1);
			lws_sul_schedule(vhd->context, 0, &vhd->sul_timer, parent_dnssec_monitor_timer_cb, 100 * LWS_US_PER_MS);

			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
		} else
			/* a short write to a regular file sets no errno */
			tx += monitor_reply_save_err(tx, tx_end, a->req,
					"Unable to write", d_path,
					w < 0 ? errno : EIO);
		close(fd);
	} else
		tx += monitor_reply_save_err(tx, tx_end, a->req,
				"Unable to open for writing", d_path, errno);

	free(zbuf);

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
get_dane_hash(const char *base_dir, const char *domain, const char *certs_dir, const char *root, int previous, char *out, size_t out_len)
{
	char cert_path[256];
	int cfd;
	struct lws_x509_cert *cert = NULL;

	out[0] = '\0';

	lws_snprintf(cert_path, sizeof(cert_path), "%s/domains/%s/certs/%s/crt/%s-%s.crt",
		base_dir, domain, certs_dir, root, previous ? "previous" : "latest");

	cfd = open(cert_path, LWS_O_RDONLY);
	if (cfd < 0) return;

	if (!lws_x509_create(&cert)) {
		struct stat st;
		if (!fstat(cfd, &st) && st.st_size > 0) {
			char *pembuf = malloc((size_t)st.st_size + 1);
			if (pembuf && read(cfd, pembuf, (unsigned int)st.st_size) == st.st_size) {
				/* mbedtls needs the PEM NUL-terminated, the NUL counted */
				pembuf[st.st_size] = '\0';
				if (lws_x509_parse_from_pem(cert, pembuf, (size_t)st.st_size + 1) >= 0) {
					union lws_tls_cert_info_results res1;
					union lws_tls_cert_info_results *res;
					res1.ns.len = 0;
					if (lws_x509_info(cert, LWS_TLS_CERT_INFO_DER_SPKI, &res1, 0) == -1 && res1.ns.len > 0) {
						size_t alloc_len = sizeof(*res) - sizeof(res1.ns.name) + (size_t)res1.ns.len;
						res = malloc(alloc_len);
						if (res) {
							res->ns.len = 0;
							if (lws_x509_info(cert, LWS_TLS_CERT_INFO_DER_SPKI, res, (size_t)res1.ns.len) == 0) {
								struct lws_genhash_ctx hash_ctx;
								uint8_t hash[32];
								if (!lws_genhash_init(&hash_ctx, LWS_GENHASH_TYPE_SHA256)) {
									if (!lws_genhash_update(&hash_ctx, (uint8_t *)res->ns.name, (size_t)res->ns.len)) {
										if (!lws_genhash_destroy(&hash_ctx, hash)) {
											char hex[65];
											for (int i = 0; i < 32; i++) lws_snprintf(&hex[i * 2], 3, "%02X", hash[i]);
											lws_snprintf(out, out_len, "3 1 1 %s", hex);
										}
									}
								}
							}
							free(res);
						}
					}
				}
			}
			if (pembuf) free(pembuf);
		}
		lws_x509_destroy(&cert);
	}
	close(cfd);
}

/*
 * The TLS table row for the conf.d entry called name, appended at tx, or
 * nothing if the entry isn't one.  The rows are the certs the ACME client
 * manages, a <fqdn>.json each, with the port in <fqdn>.port, or 0 if there's
 * no port to check it on.  A <fqdn>.port with no <fqdn>.json is listed too,
 * but as one the ACME client knows nothing about ("acme":false): it once
 * looked like a cert the ACME client looked after, but its reissue could not
 * be forced and it was never renewed.
 *
 * "client_key" says the cert's client holds its private key, and then
 * "csr_waiting" that a CSR from it is waiting to be issued, and "renew" that
 * the cert is to be reissued, for which a CSR is awaited: see
 * handle_req_get_csr().
 */

static char *
tls_row(struct vhd *vhd, const char *domain, const char *conf_d,
	const char *name, char *tx, char *tx_end, int *first)
{
	char path[1024], fqdn[256], esc_fqdn[MON_ESC_DOMAIN_SZ], buf[16];
	char dane0[128] = { 0 }, dane1[128] = { 0 };
	int port = 0, acme = 1, fd, client_key, csr_waiting, renew;
	const char *env = vhd->acme_production ? "production" : "staging";
	size_t nl = strlen(name), sl;
	struct monitor_csr c;
	struct stat st;
	ssize_t n;

	if (nl > 5 && !strcmp(name + nl - 5, ".json"))
		sl = 5;
	else if (nl > 5 && !strcmp(name + nl - 5, ".port")) {
		/* listed with its .json, if it has one */
		lws_snprintf(path, sizeof(path), "%s/%.*s.json", conf_d,
			     (int)(nl - 5), name);
		if (!stat(path, &st))
			return tx;
		sl = 5;
		acme = 0;
	} else
		return tx;

	if (nl - sl >= sizeof(fqdn))
		return tx;
	memcpy(fqdn, name, nl - sl);
	fqdn[nl - sl] = '\0';

	lws_snprintf(path, sizeof(path), "%s/%s.port", conf_d, fqdn);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			port = atoi(buf);
			if (port < 0 || port > 65535)
				port = 0;
		}
	}

	get_dane_hash(vhd->base_dir, domain, env, fqdn, 0, dane0, sizeof(dane0));
	get_dane_hash(vhd->base_dir, domain, env, fqdn, 1, dane1, sizeof(dane1));

	lws_snprintf(path, sizeof(path), "%s/%s.client-key", conf_d, fqdn);
	client_key = acme && !stat(path, &st);
	c.base_dir = vhd->base_dir;
	c.env = env;
	c.domain = domain;
	c.fqdn = fqdn;
	monitor_csr_state(&c, &csr_waiting, &renew);
	csr_waiting &= client_key;
	renew &= client_key;

	if (!*first)
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), ",");
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx),
			   "{\"fqdn\":\"%s\",\"port\":%d,\"acme\":%s,"
			   "\"client_key\":%s,\"csr_waiting\":%s,"
			   "\"renew\":%s,"
			   "\"dane0\":\"%s\",\"dane1\":\"%s\"}",
			   json_escape(esc_fqdn, sizeof(esc_fqdn), fqdn), port,
			   acme ? "true" : "false",
			   client_key ? "true" : "false",
			   csr_waiting ? "true" : "false",
			   renew ? "true" : "false", dane0, dane1);
	*first = 0;

	return tx;
}

static void
handle_req_get_tls(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];
	char esc_domain[MON_ESC_FIELD_SZ];
	DIR *d;
	struct dirent *de;

	json_escape(esc_domain, sizeof(esc_domain), a->domain);

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d", vhd->base_dir, a->domain);
	d = opendir(d_path);
	if (!d) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"domain\":\"%s\",\"tls\":[]}\n", a->req, esc_domain);
	} else {
		int first = 1;
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"domain\":\"%s\",\"tls\":[", a->req, esc_domain);
		while ((de = readdir(d))) {
			if (de->d_name[0] == '.') continue;
			tx = tls_row(vhd, a->domain, d_path, de->d_name, tx,
				     tx_end, &first);
		}
		closedir(d);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "]}\n");
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_create_tls(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];
	char p1[1024];
	char buf[4096];
	char esc_sub[MON_ESC_FIELD_SZ], esc_email[MON_ESC_FIELD_SZ];
	char esc_org[MON_ESC_FIELD_SZ], esc_url[6 * 256 + 8];
	int n, fd;

	lws_snprintf(p1, sizeof(p1), "%s/domains/%s", vhd->base_dir, a->domain);
	if (monitor_mkdir_domain(vhd, p1))
		lwsl_notice("%s: Failed to create domain dir\n", __func__);

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d", vhd->base_dir, a->domain);
	if (monitor_mkdir_domain(vhd, d_path))
		lwsl_notice("%s: Failed to create conf.d dir\n", __func__);

	/* the ACME client, in lwsws, reads this */
	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d/%s.json", vhd->base_dir, a->domain, a->subdomain);
	fd = open(d_path, O_CREAT | O_WRONLY | O_TRUNC, 0640);
	if (fd >= 0) {
		monitor_share_fd(vhd, fd);
		n = lws_snprintf(buf, sizeof(buf),
			"{\n  \"common-name\": \"%s\",\n  \"challenge-type\": \"dns-01\",\n"
			"  \"email\": \"%s\",\n  \"acme\": {\n"
			"    \"organization\": \"%s\",\n"
			"    \"directory-url\": \"%s\"\n  }\n}\n",
			json_escape(esc_sub, sizeof(esc_sub), a->subdomain),
			json_escape(esc_email, sizeof(esc_email), a->email),
			json_escape(esc_org, sizeof(esc_org), a->organization),
			json_escape(esc_url, sizeof(esc_url),
				a->directory_url[0] ? a->directory_url : "https://acme-v02.api.letsencrypt.org/directory"));

		if (write(fd, buf, (size_t)n) == (ssize_t)n) {
			if (a->port > 0) {
				char port_path[1024];
				char port_buf[32];
				int pfd;

				lws_snprintf(port_path, sizeof(port_path), "%s/domains/%s/conf.d/%s.port", vhd->base_dir, a->domain, a->subdomain);
				pfd = open(port_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
				if (pfd >= 0) {
					int pn = lws_snprintf(port_buf, sizeof(port_buf), "%d\n", a->port);
					if (write(pfd, port_buf, (size_t)pn) < 0) {
						lwsl_err("%s: Failed to write port file\n", __func__);
					}
					close(pfd);
				}
			}
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
		} else {
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Write failed\"}\n", a->req);
		}
		close(fd);
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Could not create TLS conf\"}\n", a->req);
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_delete_tls(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d/%s.json", vhd->base_dir, a->domain, a->subdomain);
	unlink(d_path);
	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d/%s.port", vhd->base_dir, a->domain, a->subdomain);
	unlink(d_path);
	/* whose its key was goes with it: a new config starts as ours */
	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/conf.d/%s.client-key", vhd->base_dir, a->domain, a->subdomain);
	unlink(d_path);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * \p mode is decided by the caller from which request this is, not sniffed
 * from the filename: a private key must be 0600 whatever the requester chose
 * to call it.
 *
 * The content is written to a sibling temp file opened O_EXCL | O_NOFOLLOW and
 * renamed over the target, so a reader never sees a half-written key or cert,
 * and a symlink planted at either path cannot redirect the write.
 */
static void
handle_req_save_acme_file(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a, const char *dir_suffix, mode_t mode)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024], t_path[1024 + 8];

	if (!a->zone_buf || !a->domain[0] || !a->subdomain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing payload, domain, or filename\"}\n", a->req);
		goto done;
	}

	if ((char *)strchr(a->domain, '/') || (char *)strstr(a->domain, "..") || (char *)strchr(a->domain, '\\') ||
	    (char *)strchr(a->subdomain, '/') || (char *)strstr(a->subdomain, "..") || (char *)strchr(a->subdomain, '\\')) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Path traversal\"}\n", a->req);
		goto done;
	}

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s", vhd->base_dir, a->domain);
	if (monitor_mkdir_domain(vhd, d_path)) {
		lwsl_notice("%s: mkdir %s failed: %d\n", __func__, d_path, errno);
	}

	if (dir_suffix[0]) {
		char p1[1024];
		char *p = (char *)dir_suffix;
		char *slash;
		lws_snprintf(p1, sizeof(p1), "%s", d_path);
		while ((slash = (char *)strchr(p, '/')) != NULL) {
			*slash = '\0';
			lws_snprintf(p1 + strlen(p1), sizeof(p1) - strlen(p1), "/%s", p);
			if (monitor_mkdir_domain(vhd, p1)) {
				lwsl_notice("%s: mkdir %s failed: %d\n", __func__, p1, errno);
			}
			*slash = '/';
			p = slash + 1;
		}
		lws_snprintf(p1 + strlen(p1), sizeof(p1) - strlen(p1), "/%s", p);
		if (monitor_mkdir_domain(vhd, p1)) {
			lwsl_notice("%s: mkdir %s failed: %d\n", __func__, p1, errno);
		}
	}

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/%s/%s", vhd->base_dir, a->domain, dir_suffix, a->subdomain);

	lws_snprintf(t_path, sizeof(t_path), "%s.tmp", d_path);
	unlink(t_path); /* a leftover from an interrupted earlier save */

	int fd = open(t_path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, mode);
	if (fd >= 0) {
		/* the mode argument is subject to the umask, this is not */
		if (fchmod(fd, mode) < 0)
			lwsl_notice("%s: fchmod %s failed: %d\n", __func__, t_path, errno);

		const char *what = NULL;
		ssize_t w;
		int en = 0;

		w = write(fd, a->zone_buf, (size_t)a->zone_len);
		if (w != (ssize_t)a->zone_len) {
			what = "Unable to write";
			/* a short write to a regular file sets no errno */
			en = w < 0 ? errno : EIO;
		} else if (fsync(fd)) {
			what = "Unable to fsync";
			en = errno;
		} else if (rename(t_path, d_path)) {
			what = "Unable to rename into place";
			en = errno;
		}

		if (!what) {
			int link_err = 0;

			if ((char *)strstr(a->subdomain, ".crt") || (char *)strstr(a->subdomain, ".key")) {
				char link_path[1024];
				lws_strncpy(link_path, d_path, sizeof(link_path));
				char *p = link_path + strlen(link_path);

				if ((char *)strstr(a->subdomain, "-fullchain.crt"))
					p -= 14; /* len("-fullchain.crt") */
				else
					p -= 4; /* len(".crt") or len(".key") */

				p -= 16; /* len("-YYYYMMDD-HHMMSS") */

				if (p > link_path && *p == '-') {
					if ((char *)strstr(a->subdomain, "-fullchain.crt"))
						lws_snprintf(p, sizeof(link_path) - (size_t)(p - link_path), "-latest-fullchain.crt");
					else if ((char *)strstr(a->subdomain, ".crt"))
						lws_snprintf(p, sizeof(link_path) - (size_t)(p - link_path), "-latest.crt");
					else if ((char *)strstr(a->subdomain, ".key"))
						lws_snprintf(p, sizeof(link_path) - (size_t)(p - link_path), "-latest.key");

					/*
					 * the outgoing cert stays linked as
					 * -previous, which ${DANE1/...}
					 * publishes the TLSA for
					 */
					if (lws_dir_symlink_rotate(link_path,
							a->subdomain, "-latest",
							"-previous")) {
						link_err = errno;
						lwsl_err("%s: unable to link %s -> %s: %s\n",
							 __func__, link_path,
							 a->subdomain,
							 strerror(link_err));
					}
				}
			}

			/*
			 * The file is saved either way, but if -latest still
			 * points at the old one, nothing will use it: the
			 * requester needs to know
			 */
			if (link_err)
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Saved, but -latest link failed, errno %d\"}\n", a->req, link_err);
			else
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
		} else {
			unlink(t_path);
			tx += monitor_reply_save_err(tx, tx_end, a->req, what,
						     t_path, en);
		}
		close(fd);
	} else
		tx += monitor_reply_save_err(tx, tx_end, a->req,
				"Unable to open for writing", t_path, errno);
done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_save_auth_key(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	handle_req_save_acme_file(vhd, root_pss, a, "", 0600);
}

/*
 * The ACME client can't read back the account key it had us store, so it
 * asks for it at each acquisition: without it, it would make a new key, and
 * so a new account at the CA, every time.  Only the ACME client may ask (see
 * monitor-ipc-auth.c), and only for a "<name>-auth.jwk" in the domain's
 * directory.  The answer is the key's private JWK as base64url, or "none"
 * when there isn't one, so it knows to make one.
 */
static void
handle_req_get_auth_key(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	size_t sl = strlen(a->subdomain);
	char path[1024], *exp = NULL, *b64 = NULL;
	int el = 8192, n, bl = 0;
	struct lws_jwk jwk;
	struct stat st;

	memset(&jwk, 0, sizeof(jwk));

	/* the request handling already refused traversal and non-DNS names */
	if (sl <= 9 || strcmp(a->subdomain + sl - 9, "-auth.jwk")) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Not an account key\"}\n", a->req);
		goto done;
	}

	lws_snprintf(path, sizeof(path), "%s/domains/%s/%s", vhd->base_dir, a->domain, a->subdomain);

	if (lstat(path, &st) && errno == ENOENT) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"none\":true,\"msg\":\"No account key\"}\n", a->req);
		goto done;
	}

	/* we only ever store it as a plain file, see handle_req_save_acme_file() */
	if (!S_ISREG(st.st_mode) || lws_jwk_load(&jwk, path, NULL, NULL)) {
		lwsl_notice("%s: unable to load %s\n", __func__, path);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Unable to load account key\"}\n", a->req);
		goto done;
	}

	exp = malloc((size_t)el);
	b64 = malloc((size_t)el * 2);
	if (exp && b64) {
		n = lws_jwk_export(&jwk, LWSJWKF_EXPORT_PRIVATE | LWSJWKF_EXPORT_NOCRLF, exp, &el);
		if (n > 0)
			bl = lws_b64_encode_string_url(exp, n, b64, 8192 * 2);
	}

	/* the whole line, or none of it */
	if (bl <= 0 || (size_t)bl + 128 > lws_ptr_diff_size_t(tx_end, tx))
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Unable to send account key\"}\n", a->req);
	else
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"jwk\":\"%.*s\"}\n", a->req, bl, b64);

	if (exp) {
		lws_explicit_bzero(exp, 8192);
		free(exp);
	}
	if (b64) {
		lws_explicit_bzero(b64, 8192 * 2);
		free(b64);
	}

done:
	lws_jwk_destroy(&jwk);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * vhd->acme_production decides which certs/ subdir we save into, read
 * validity from and embed DANE records for.  It's owned by the contents of
 * <base_dir>/acme_config.json (the same source the acme client re-reads
 * each aging pass), so refresh our copy from it rather than relying on
 * some earlier state going stale
 */
static void
handle_req_save_cert(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char dir_suffix[64];
	refresh_acme_production(vhd);
	lws_snprintf(dir_suffix, sizeof(dir_suffix), "certs/%s/crt", vhd->acme_production ? "production" : "staging");
	handle_req_save_acme_file(vhd, root_pss, a, dir_suffix, 0644);
}

static void
handle_req_save_key(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char dir_suffix[64];
	refresh_acme_production(vhd);
	lws_snprintf(dir_suffix, sizeof(dir_suffix), "certs/%s/key", vhd->acme_production ? "production" : "staging");
	handle_req_save_acme_file(vhd, root_pss, a, dir_suffix, 0600);
}

static void
handle_req_save_dns_challenge(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	if (!a->zone_buf || !a->domain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing payload or domain\"}\n", a->req);
		goto done;
	}

	if ((char *)strchr(a->domain, '/') || (char *)strstr(a->domain, "..") || (char *)strchr(a->domain, '\\')) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Path traversal\"}\n", a->req);
		goto done;
	}

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/%s.zone.acme", vhd->base_dir, a->domain, a->domain);

	int fd = open(d_path, O_CREAT | O_WRONLY | O_TRUNC, 0640);
	if (fd >= 0) {
		ssize_t w = write(fd, a->zone_buf, (size_t)a->zone_len);

		if (w == (ssize_t)a->zone_len)
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
		else
			/* a short write to a regular file sets no errno */
			tx += monitor_reply_save_err(tx, tx_end, a->req,
					"Unable to write", d_path,
					w < 0 ? errno : EIO);
		close(fd);

		/* re-sign with the .acme challenge TXT merged in */
		monitor_zone_needs_resign(vhd, a->domain);

		char trigger_path[512];
		lws_snprintf(trigger_path, sizeof(trigger_path), "%s/domains/.acme_trigger_%s", vhd->base_dir, a->domain);
		int t_fd = open(trigger_path, O_CREAT | O_WRONLY, 0600);
		if (t_fd >= 0) close(t_fd);
		unlink(trigger_path);

	} else
		tx += monitor_reply_save_err(tx, tx_end, a->req,
				"Unable to open for writing", d_path, errno);
done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_cleanup_dns_challenge(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	if (!a->domain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing domain\"}\n", a->req);
		goto done;
	}

	if ((char *)strchr(a->domain, '/') || (char *)strstr(a->domain, "..") || (char *)strchr(a->domain, '\\')) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Path traversal\"}\n", a->req);
		goto done;
	}

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/%s.zone.acme", vhd->base_dir, a->domain, a->domain);
	unlink(d_path);

	/* re-sign without the challenge */
	monitor_zone_needs_resign(vhd, a->domain);

	char trigger_path[512];
	lws_snprintf(trigger_path, sizeof(trigger_path), "%s/domains/.acme_trigger_%s", vhd->base_dir, a->domain);
	int t_fd = open(trigger_path, O_CREAT | O_WRONLY, 0600);
	if (t_fd >= 0) close(t_fd);
	unlink(trigger_path);

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_all_tls(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];
	DIR *d, *d2;
	struct dirent *de, *de2;
	int first_dom = 1;

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"all_tls\":[", a->req);

	lws_snprintf(d_path, sizeof(d_path), "%s/domains", vhd->base_dir);
	d = opendir(d_path);
	if (d) {
		while ((de = readdir(d))) {
			if (de->d_name[0] == '.') continue;
			char conf_path[1024], esc_name[MON_ESC_DOMAIN_SZ];
			lws_snprintf(conf_path, sizeof(conf_path), "%s/domains/%s/conf.d", vhd->base_dir, de->d_name);
			d2 = opendir(conf_path);
			if (d2) {
				if (!first_dom) tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), ",");
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"domain\":\"%s\",\"tls\":[", json_escape(esc_name, sizeof(esc_name), de->d_name));
				int first_tls = 1;
				while ((de2 = readdir(d2))) {
					if (de2->d_name[0] == '.') continue;
					tx = tls_row(vhd, de->d_name, conf_path,
						     de2->d_name, tx, tx_end,
						     &first_tls);
				}
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "]}");
				first_dom = 0;
				closedir(d2);
			}
		}
		closedir(d);
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "]}\n");
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_cert_validity(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char cert_path[512];
	int days_left = 0, total_days = 0, csr_waiting, renew;
	struct monitor_csr c;

	refresh_acme_production(vhd);

	if (!a->domain[0] || !a->subdomain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing domain or subdomain\"}\n", a->req);
		goto done;
	}

	if ((char *)strchr(a->domain, '/') || (char *)strstr(a->domain, "..") || (char *)strchr(a->domain, '\\') ||
	    (char *)strchr(a->subdomain, '/') || (char *)strstr(a->subdomain, "..") || (char *)strchr(a->subdomain, '\\')) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Path traversal\"}\n", a->req);
		goto done;
	}

	/*
	 * For a cert whose key its client holds, the ACME client goes by
	 * whether a CSR from the client is waiting, and whether a reissue was
	 * asked for, as well as by how long the cert has left: see
	 * handle_req_get_csr().  They are there or not whether or not there
	 * is a cert yet.
	 */
	monitor_csr_for(vhd, a, &c);
	monitor_csr_state(&c, &csr_waiting, &renew);

	lws_snprintf(cert_path, sizeof(cert_path), "%s/domains/%s/certs/%s/crt/%s-latest.crt",
			vhd->base_dir, a->domain, vhd->acme_production ? "production" : "staging", a->subdomain);

	if (!lws_tls_cert_get_x509_remaining(vhd->context, cert_path, &days_left, &total_days)) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"days_left\":%d,\"total_days\":%d,\"csr_waiting\":%s,\"renew\":%s}\n", a->req, days_left, total_days, csr_waiting ? "true" : "false", renew ? "true" : "false");
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Could not read certificate\",\"csr_waiting\":%s,\"renew\":%s}\n", a->req, csr_waiting ? "true" : "false", renew ? "true" : "false");
	}

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * Certs whose private key their client holds, see monitor-csr.c for what is
 * kept about them and where
 */

static void
monitor_csr_for(struct vhd *vhd, const struct monitor_req_args *a,
		struct monitor_csr *c)
{
	refresh_acme_production(vhd);

	c->base_dir	= vhd->base_dir;
	c->env		= vhd->acme_production ? "production" : "staging";
	c->domain	= a->domain;
	c->fqdn		= a->subdomain;
}

/* the csr dir for the domain's certs, made if it isn't there */

static void
monitor_csr_mkdir(struct vhd *vhd, const struct monitor_csr *c)
{
	const char *part[] = { "", "/certs", "/", c->env, "/csr" };
	char path[1024];
	size_t n, m;

	m = (size_t)lws_snprintf(path, sizeof(path), "%s/domains/%s",
				 c->base_dir, c->domain);

	for (n = 0; n < LWS_ARRAY_SIZE(part); n++) {
		m += (size_t)lws_snprintf(path + m, sizeof(path) - m, "%s",
					  part[n]);
		/* the "/" before the env is not a directory of its own */
		if (part[n][0] == '/' && !part[n][1])
			continue;
		if (monitor_mkdir_domain(vhd, path))
			lwsl_notice("%s: mkdir %s failed: %d\n", __func__, path,
				    errno);
	}
}

/*
 * The ACME client can't read the CSR its cert's client filed, so it asks for
 * it as an acquisition for that cert starts.  Only the ACME client may ask
 * (see monitor-ipc-auth.c).  The answer is the CSR as it was filed, or "none"
 * when none is waiting.
 */

static void
handle_req_get_csr(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[1024], csr[MON_CSR_B64_MAX + 1];
	struct monitor_csr c;
	int n;

	monitor_csr_for(vhd, a, &c);

	if (!a->subdomain[0] ||
	    monitor_csr_path(&c, "csr", path, sizeof(path))) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing or overlong name\"}\n", a->req);
		goto done;
	}

	n = monitor_csr_read(path, csr);
	if (!n)
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"none\":true,\"msg\":\"No CSR waiting\"}\n", a->req);
	else if (n < 0 || (size_t)n + 128 > lws_ptr_diff_size_t(tx_end, tx))
		/* the whole line, or none of it */
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Unable to send the CSR\"}\n", a->req);
	else
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"csr\":\"%s\"}\n", a->req, csr);

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * The ACME client had the cert for a client's CSR stored, and says which CSR
 * that was, see monitor_csr_issued()
 */

static void
handle_req_csr_issued(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	struct monitor_csr c;

	monitor_csr_for(vhd, a, &c);

	if (!a->subdomain[0] || !a->zone_buf || a->zone_len <= 0) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing name or CSR\"}\n", a->req);
		goto done;
	}

	switch (monitor_csr_issued(&c, a->zone_buf, (size_t)a->zone_len)) {
	case MON_CSR_ISSUED:
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
		break;
	case MON_CSR_SUPERSEDED:
		lwsl_notice("%s: %s: the CSR issued is no longer the one "
			    "waiting\n", __func__, a->subdomain);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"superseded\":true}\n", a->req);
		break;
	default:
		tx += monitor_reply_save_err(tx, tx_end, a->req,
				"Unable to note the CSR as issued",
				a->subdomain, errno);
		break;
	}

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * The cert is to be reissued, but its client holds its key: leave that for
 * the client to be told, see monitor_csr_renew()
 */

static void
handle_req_csr_renew(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	struct monitor_csr c;

	monitor_csr_for(vhd, a, &c);

	if (!a->subdomain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing name\"}\n", a->req);
		goto done;
	}

	monitor_csr_mkdir(vhd, &c);

	if (monitor_csr_renew(&c))
		tx += monitor_reply_save_err(tx, tx_end, a->req,
				"Unable to leave the reissue for the client",
				a->subdomain, errno);
	else
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * The admin says whether the cert's client holds its private key: a->enabled
 * if so.  The ACME client then never makes a key for the cert, and the cert
 * distribution server never sends one, so a cert that changes hands either
 * way is only served again once it is reissued for the new holder's key.
 */

static void
handle_req_set_tls_client_key(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	struct monitor_csr c;
	char path[1024];
	struct stat st;
	int fd;

	monitor_csr_for(vhd, a, &c);

	/* only a cert the ACME client has a config for can be one */
	lws_snprintf(path, sizeof(path), "%s/domains/%s/conf.d/%s.json",
		     vhd->base_dir, a->domain, a->subdomain);
	if (!a->subdomain[0] || stat(path, &st)) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"No ACME config for this certificate\"}\n", a->req);
		goto done;
	}

	lws_snprintf(path, sizeof(path), "%s/domains/%s/conf.d/%s.client-key",
		     vhd->base_dir, a->domain, a->subdomain);

	if (!a->enabled) {
		if (unlink(path) && errno != ENOENT) {
			tx += monitor_reply_save_err(tx, tx_end, a->req,
					"Unable to remove", path, errno);
			goto done;
		}
	} else {
		/* the ACME client, in lwsws, looks for this */
		fd = open(path, O_CREAT | O_WRONLY | O_NOFOLLOW, 0640);
		if (fd < 0) {
			tx += monitor_reply_save_err(tx, tx_end, a->req,
					"Unable to open for writing", path,
					errno);
			goto done;
		}
		monitor_share_fd(vhd, fd);
		close(fd);

		/*
		 * Its CSRs are filed by the cert distribution server's stub,
		 * which makes no dirs here, and only ever serves production
		 * certs, whichever kind the ACME client is getting just now
		 */
		monitor_csr_mkdir(vhd, &c);
		c.env = "production";
		monitor_csr_mkdir(vhd, &c);
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_acme_config(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	lws_snprintf(d_path, sizeof(d_path), "%s/acme_config.json", vhd->base_dir);
	int fd = open(d_path, O_RDONLY);
	if (fd >= 0) {
		char buf[4096];
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		/* a read that filled the buffer truncated the file */
		if (n > 0 && (size_t)n < sizeof(buf) - 1) {
			buf[n] = '\0';
			if (json_snippet_valid(buf))
				json_snippet_flatten(buf);
			else
				lws_strncpy(buf, "{}", sizeof(buf));
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_acme_config\",\"status\":\"ok\",\"config\":%s}\n", buf);
		} else {
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_acme_config\",\"status\":\"ok\",\"config\":{}}\n");
		}
		close(fd);
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_acme_config\",\"status\":\"ok\",\"config\":{}}\n");
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_set_acme_config(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];
	char buf[4096];
	char esc_email[MON_ESC_FIELD_SZ], esc_org[MON_ESC_FIELD_SZ];
	char esc_country[MON_ESC_FIELD_SZ], esc_state[MON_ESC_FIELD_SZ];
	char esc_locality[MON_ESC_FIELD_SZ], esc_profile[MON_ESC_FIELD_SZ];
	int n, fd;

	/* not given, or out of range: the default, see monitor_sign_validity_load() */
	if (a->sign_validity_days < 1 ||
	    a->sign_validity_days > MON_SIGN_VALIDITY_MAX_DAYS)
		a->sign_validity_days = MON_SIGN_VALIDITY_DEFAULT_DAYS;

	lws_snprintf(d_path, sizeof(d_path), "%s/acme_config.json", vhd->base_dir);
	fd = open(d_path, O_CREAT | O_WRONLY | O_TRUNC, 0640);
	if (fd >= 0) {
		monitor_share_fd(vhd, fd);
		n = lws_snprintf(buf, sizeof(buf),
			"{\n  \"enabled\": %s,\n  \"production\": %s,\n  \"email\": \"%s\",\n"
			"  \"organization\": \"%s\",\n  \"country\": \"%s\",\n  \"state\": \"%s\",\n"
			"  \"locality\": \"%s\",\n  \"profile\": \"%s\",\n  \"sign_validity_days\": %d\n}\n",
			a->enabled ? "true" : "false",
			a->production ? "true" : "false",
			json_escape(esc_email, sizeof(esc_email), a->email),
			json_escape(esc_org, sizeof(esc_org), a->organization),
			json_escape(esc_country, sizeof(esc_country), a->country),
			json_escape(esc_state, sizeof(esc_state), a->state),
			json_escape(esc_locality, sizeof(esc_locality), a->locality),
			json_escape(esc_profile, sizeof(esc_profile), a->profile),
			a->sign_validity_days);

		if (write(fd, buf, (size_t)n) == (ssize_t)n) {
			vhd->signature_duration = (uint32_t)a->sign_validity_days * 24 * 3600;
			/* keep our env choice in step with what we just wrote */
			vhd->acme_production = a->production ? 1 : 0;
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"set_acme_config\",\"status\":\"ok\"}\n");
		} else {
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"set_acme_config\",\"status\":\"error\",\"msg\":\"Write failed\"}\n");
		}
		close(fd);
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"set_acme_config\",\"status\":\"error\",\"msg\":\"Could not open config\"}\n");
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_set_domain_acme(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	lws_snprintf(d_path, sizeof(d_path), "%s/domains/%s/acme_disabled", vhd->base_dir, a->domain);
	if (a->enabled) {
		unlink(d_path);
	} else {
		int fd = open(d_path, O_CREAT | O_WRONLY | O_TRUNC, 0640);
		if (fd >= 0) {
			monitor_share_fd(vhd, fd);
			close(fd);
		}
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"set_domain_acme\",\"status\":\"ok\"}\n");
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_get_acme_log(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char d_path[1024];

	lws_snprintf(d_path, sizeof(d_path), "%s/acme.log", vhd->base_dir);
	int fd = open(d_path, O_RDONLY);
	if (fd >= 0) {
		char buf[4096];
		lws_filepos_t size = (lws_filepos_t)lseek(fd, 0, SEEK_END);
		lws_filepos_t start = 0;
		if (size > 4000) start = size - 4000;
		if (lseek(fd, (off_t)start, SEEK_SET) >= 0) {
			ssize_t n = read(fd, buf, sizeof(buf) - 1);
			if (n > 0) {
				buf[n] = '\0';
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_acme_log\",\"status\":\"ok\",\"log\":\"");
				for (ssize_t i = 0; i < n; i++) {
					/*
					 * Each iteration can store two bytes and
					 * the closing "\"}\n" needs four more, so
					 * stop while both still fit: this shares
					 * the one tx buffer with any responses
					 * already composed into it by earlier
					 * requests from the same read
					 */
					if (tx >= tx_end - 12) {
						tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "...");
						break;
					}
					if (buf[i] == '\n') { *tx++ = '\\'; *tx++ = 'n'; }
					else if (buf[i] == '"') { *tx++ = '\\'; *tx++ = '"'; }
					else if (buf[i] == '\\') { *tx++ = '\\'; *tx++ = '\\'; }
					else if (buf[i] >= 32 && buf[i] <= 126) *tx++ = buf[i];
				}
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\"}\n");
			} else {
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_acme_log\",\"status\":\"ok\",\"log\":\"\"}\n");
			}
		}
		close(fd);
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"get_acme_log\",\"status\":\"ok\",\"log\":\"No log found.\"}\n");
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_trigger_resign(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);

	lwsl_notice("%s: ACME client triggered immediate re-sign for all zones\n", __func__);
	lws_sul_schedule(vhd->context, 0, &vhd->sul_timer, parent_dnssec_monitor_timer_cb, 100 * LWS_US_PER_MS);

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"trigger_resign\",\"status\":\"ok\"}\n");
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_update_whois(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char decoded[8192], canon[LWS_WHOIS_CANON_MAX + 1];
	int n, m, problems = 0;

	if (!a->domain[0] || !a->zone_buf) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"update_whois\",\"status\":\"error\",\"msg\":\"Missing arguments\"}\n");
		goto done;
	}

	/*
	 * The whois payload is peer-supplied and untrusted: only its
	 * canonicalized form may be stored, and only if every member of
	 * the payload was schema-conformant.  Otherwise the stored file is
	 * left untouched rather than being truncated with junk.
	 */
	n = lws_b64_decode_string(a->zone_buf, decoded, sizeof(decoded));
	m = n > 0 ? lws_whois_json_purify(canon, sizeof(canon), decoded,
					  (size_t)n, &problems) : -1;
	if (m < 0 || problems) {
		lwsl_notice("%s: Rejecting non-canonical whois payload\n", __func__);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"update_whois\",\"status\":\"error\",\"msg\":\"Invalid whois content\"}\n");
		goto done;
	}

	{
		char path[1024];
		int fd;

		lws_snprintf(path, sizeof(path), "%s/domains/%s/whois.json", vhd->base_dir, a->domain);
		fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0640);
		if (fd >= 0) {
			monitor_share_fd(vhd, fd);
			if (write(fd, canon, (size_t)m) < 0)
				lwsl_err("%s: Failed to write whois.json\n", __func__);
			close(fd);
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"update_whois\",\"status\":\"ok\"}\n");
		} else {
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"update_whois\",\"status\":\"error\",\"msg\":\"Could not open whois.json\"}\n");
		}
	}

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_regen_keys(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);

	if (vhd->ops && vhd->ops->keygen) {
		struct lws_dht_dnssec_keygen_args kargs;
		memset(&kargs, 0, sizeof(kargs));
		char wd[1024];
		lws_snprintf(wd, sizeof(wd), "%s/domains/%s", vhd->base_dir, a->domain);
		kargs.domain = a->domain;
		kargs.workdir = wd;

		if (!strcmp(a->key_type, "ES256")) { kargs.type = "EC"; kargs.curve = "P-256"; kargs.bits = 256; }
		else if (!strcmp(a->key_type, "ES384")) { kargs.type = "EC"; kargs.curve = "P-384"; kargs.bits = 384; }
		else if (!strcmp(a->key_type, "R1024")) { kargs.type = "RSA"; kargs.bits = 1024; }
		else if (!strcmp(a->key_type, "R2048")) { kargs.type = "RSA"; kargs.bits = 2048; }
		else { kargs.type = "EC"; kargs.curve = "P-256"; kargs.bits = 256; }

		if (!vhd->ops->keygen(vhd->context, &kargs)) {
			monitor_zone_needs_resign(vhd, a->domain);
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
		} else {
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Key generation failed\"}\n", a->req);
		}
	} else {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Keygen unsupported\"}\n", a->req);
	}
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * The CA's directory object advertises the profiles it offers as the keys of
 * meta.profiles (the values are just links to documentation).  We parse it as
 * it streams in, and collect the names into a compact object of our own:
 * our replies are one JSON object per line, so the CA's formatting must not
 * reach the browser.
 */

static const char * const acme_dir_paths[] = {
	"meta.profiles.*",
};

static signed char
acme_dir_cb(struct lejp_ctx *ctx, char reason)
{
	struct acme_profiles_fetch_info *afi =
			(struct acme_profiles_fetch_info *)ctx->user;
	char name[64], esc[128];
	size_t room;
	int n;

	if (reason == LEJPCB_COMPLETE) {
		afi->parse_ok = 1;
		return 0;
	}

	if (reason != LEJPCB_VAL_STR_END || !ctx->path_match)
		return 0;

	lejp_get_wildcard(ctx, 0, name, (int)sizeof(name));
	if (!name[0] || strlen(name) >= sizeof(name) - 1)
		/* nothing, or too long to be sure we have all of it */
		return 0;

	lws_json_purify(esc, name, (int)sizeof(esc), NULL);

	room = sizeof(afi->profiles) - afi->profiles_len;
	n = lws_snprintf(afi->profiles + afi->profiles_len, room, "%s\"%s\":true",
			 afi->profiles_len ? "," : "", esc);
	if ((size_t)n >= room - 1) {
		/* doesn't fit: drop the partial member, keep what we had */
		afi->profiles[afi->profiles_len] = '\0';
		return 0;
	}
	afi->profiles_len += (size_t)n;

	return 0;
}

/*
 * Send the browser that asked the outcome of the directory fetch, if it is
 * still connected, and destroy the fetch.  @err is NULL on success.
 */

static void
acme_profiles_finish(struct vhd *vhd, struct lws *wsi,
		     struct acme_profiles_fetch_info *afi, const char *err)
{
	struct pss *wpss = afi->root_pss;
	char esc[192];
	size_t room;
	int found = 0, n;

	if (afi->in_connect) {
		/*
		 * Still inside lws_client_connect_via_info(), which may yet
		 * return NULL: leave the fetch for its caller to finish
		 */
		if (err != afi->err)
			lws_strncpy(afi->err, err ? err : "connection failed",
				    sizeof(afi->err));
		afi->failed_early = 1;
		if (wsi)
			lws_set_opaque_user_data(wsi, NULL);

		return;
	}

	/*
	 * The fetch was made on the thread of the connection that asked, so
	 * if it is still listed, it is still that thread's to queue on
	 */
	if (vhd) {
		lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++ vhd */
		lws_start_foreach_dll(struct lws_dll2 *, p, lws_dll2_get_head(&vhd->clients)) {
			if (lws_container_of(p, struct pss, list) == wpss)
				found = 1;
		} lws_end_foreach_dll(p);
		lws_start_foreach_dll(struct lws_dll2 *, p, lws_dll2_get_head(&vhd->ui_clients)) {
			if (lws_container_of(p, struct pss, list) == wpss)
				found = 1;
		} lws_end_foreach_dll(p);
		lws_pthread_mutex_unlock(&vhd->lock); /* ------------------- vhd */
	}

	if (err)
		lws_json_purify(esc, err, (int)sizeof(esc), NULL);

	if (!err)
		lwsl_notice("%s: ACME directory offers profiles {%s}\n",
			    __func__, afi->profiles);
	else
		lwsl_notice("%s: ACME directory fetch failed: %s\n",
			    __func__, esc);

	if (found) {
		room = sizeof(wpss->tx) - LWS_PRE - wpss->tx_len;
		if (err)
			n = lws_snprintf((char *)&wpss->tx[LWS_PRE + wpss->tx_len],
					 room, "{\"req\":\"get_acme_profiles\","
					 "\"status\":\"error\",\"msg\":\"Unable to "
					 "list ACME profiles: %s\"}\n", esc);
		else
			n = lws_snprintf((char *)&wpss->tx[LWS_PRE + wpss->tx_len],
					 room, "{\"req\":\"get_acme_profiles\","
					 "\"status\":\"ok\",\"profiles\":{%s}}\n",
					 afi->profiles);

		/* only a whole line may be queued */
		if ((size_t)n < room - 1) {
			wpss->tx_len += (size_t)n;
			if (wpss->cwsi)
				lws_callback_on_writable(wpss->cwsi);
			if (wpss->wsi)
				lws_callback_on_writable(wpss->wsi);
		}
	}

	lejp_destruct(&afi->jctx);
	afi->magic = 0;
	free(afi);
	if (wsi)
		lws_set_opaque_user_data(wsi, NULL);
}

struct lws * handle_req_get_acme_profiles(struct vhd *vhd, struct pss *root_pss, const char *directory_url)
{
	struct lws_client_connect_info i;
	memset(&i, 0, sizeof(i));
	i.context = vhd->context;
	struct lws_vhost *vh = lws_get_vhost_by_name(vhd->context, "root-monitor-dummy");
	i.vhost = vh ? vh : vhd->vhost;

	i.address = vhd->acme_production ? "acme-v02.api.letsencrypt.org" : "acme-staging-v02.api.letsencrypt.org";
	i.port = 443;
	i.ssl_connection = LCCSCF_USE_SSL;
	i.alpn = "http/1.1";
	i.method = "GET";
	i.path = "/directory";
	i.host = i.address;
	i.origin = i.address;
	i.protocol = "lws-dht-dnssec-monitor";

	struct acme_profiles_fetch_info *afi = malloc(sizeof(*afi));
	if (!afi)
		return NULL;

	memset(afi, 0, sizeof(*afi));
	afi->magic = ACME_PROFILES_MAGIC;
	afi->root_pss = root_pss;
	lejp_construct(&afi->jctx, acme_dir_cb, afi, acme_dir_paths,
		       LWS_ARRAY_SIZE(acme_dir_paths));
	i.opaque_user_data = afi;

	lwsl_notice("%s: Fetching ACME directory from https://%s%s\n",
		    __func__, i.address, i.path);

	afi->in_connect = 1;
	struct lws *wsi = lws_client_connect_via_info(&i);
	afi->in_connect = 0;

	if (afi->failed_early)
		/* the wsi is gone or going, and no longer points to afi */
		acme_profiles_finish(vhd, NULL, afi, afi->err);
	else if (!wsi)
		acme_profiles_finish(vhd, NULL, afi, "connection failed");

	return wsi;
}

static void handle_get_acme_profiles_wrapper(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	handle_req_get_acme_profiles(vhd, root_pss, NULL);
}

static void
handle_req_get_dist_server_domain(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[1024];
	char domain[256] = "";
	int fd;

	lws_snprintf(path, sizeof(path), "%s/dist_server_domain.txt", vhd->base_dir);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		ssize_t n = read(fd, domain, sizeof(domain) - 1);
		if (n < 0) n = 0;
		domain[n] = '\0';
		if (n > 0) {
			char *nl = (char *)strchr(domain, '\n');
			if (nl) *nl = '\0';
		}
		close(fd);
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"domain\":\"%s\"}\n", a->req, domain);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_set_dist_server_domain(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[1024];
	int fd;

	lws_snprintf(path, sizeof(path), "%s/dist_server_domain.txt", vhd->base_dir);

	if (!a->domain[0]) {
		unlink(path);
	} else {
		fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0640);
		if (fd >= 0) {
			if (write(fd, a->domain, strlen(a->domain)) < 0) {
				lwsl_err("%s: Failed writing dist server domain\n", __func__);
			}
			close(fd);
		} else {
			lwsl_err("%s: Failed to open %s for write (errno=%d)\n", __func__, path, errno);
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Failed to write configuration\"}\n", a->req);
			goto done;
		}
	}
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\"}\n", a->req);
done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * Copy pem src into the json string being built at *pp, escaping \n as
 * \\n and dropping \r, keeping two bytes of headroom at tx_end
 */

static void
json_escape_into(char **pp, char *tx_end, const char *src)
{
	char *tx = *pp;

	while (src && *src) {
		if (tx >= tx_end - 2)
			break;
		if (*src == '\n') {
			*tx++ = '\\';
			*tx++ = 'n';
		} else
			if (*src != '\r')
				*tx++ = *src;
		src++;
	}

	*pp = tx;
}

static void
handle_req_provisioning_bundle(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[512], *ca = NULL, *crt = NULL, *key = NULL;
	struct stat st;
	int fd;

	if (!a->domain[0] || !a->subdomain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing domain or subdomain\"}\n", a->req);
		goto bail;
	}

	generate_client_cert(vhd, a->domain, a->subdomain);

	lws_snprintf(path, sizeof(path), "%s/pki/distribution-ca.crt", vhd->base_dir);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			ca = malloc((size_t)st.st_size + 1);
			if (ca && read(fd, ca, (size_t)st.st_size) == (ssize_t)st.st_size) ca[st.st_size] = '\0';
			else { free(ca); ca = NULL; }
		}
		close(fd);
	}

	lws_snprintf(path, sizeof(path), "%s/domains/%s/dist-client/distribution-client-%s.crt", vhd->base_dir, a->domain, a->subdomain);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			crt = malloc((size_t)st.st_size + 1);
			if (crt && read(fd, crt, (size_t)st.st_size) == (ssize_t)st.st_size) crt[st.st_size] = '\0';
			else { free(crt); crt = NULL; }
		}
		close(fd);
	}

	lws_snprintf(path, sizeof(path), "%s/domains/%s/dist-client/distribution-client-%s.key", vhd->base_dir, a->domain, a->subdomain);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			key = malloc((size_t)st.st_size + 1);
			if (key && read(fd, key, (size_t)st.st_size) == (ssize_t)st.st_size) key[st.st_size] = '\0';
			else { free(key); key = NULL; }
		}
		close(fd);
	}

	if (!ca || !crt || !key) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Certificate files not found on server\"}\n", a->req);
		goto bail;
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"subdomain\":\"%s\",\"ca\":\"", a->req, a->subdomain);
	json_escape_into(&tx, tx_end, ca);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\",\"cert\":\"");
	json_escape_into(&tx, tx_end, crt);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\",\"key\":\"");
	json_escape_into(&tx, tx_end, key);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\"}\n");

bail:
	if (ca) free(ca);
	if (crt) free(crt);
	if (key) free(key);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_download_dist_ca(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[512], *ca = NULL;
	struct stat st;
	int fd;

	lws_snprintf(path, sizeof(path), "%s/pki/distribution-ca.crt", vhd->base_dir);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			ca = malloc((size_t)st.st_size + 1);
			if (ca && read(fd, ca, (size_t)st.st_size) == (ssize_t)st.st_size) ca[st.st_size] = '\0';
			else { free(ca); ca = NULL; }
		}
		close(fd);
	}

	if (!ca) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"CA not found\"}\n", a->req);
		root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
		return;
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"ca\":\"", a->req);
	json_escape_into(&tx, tx_end, ca);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\"}\n");

	free(ca);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

static void
handle_req_download_dist_server(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	char path[512], *ca = NULL, *crt = NULL, *key = NULL;
	struct stat st;
	int fd;

	if (!a->domain[0]) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing domain parameter\"}\n", a->req);
		root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
		return;
	}

	generate_dist_server_cert(vhd, a->domain);

	lws_snprintf(path, sizeof(path), "%s/pki/distribution-ca.crt", vhd->base_dir);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			ca = malloc((size_t)st.st_size + 1);
			if (ca && read(fd, ca, (size_t)st.st_size) == (ssize_t)st.st_size) ca[st.st_size] = '\0';
			else { free(ca); ca = NULL; }
		}
		close(fd);
	}

	lws_snprintf(path, sizeof(path), "%s/pki/distribution-server-%s.crt", vhd->base_dir, a->domain);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			crt = malloc((size_t)st.st_size + 1);
			if (crt && read(fd, crt, (size_t)st.st_size) == (ssize_t)st.st_size) crt[st.st_size] = '\0';
			else { free(crt); crt = NULL; }
		}
		close(fd);
	}

	lws_snprintf(path, sizeof(path), "%s/pki/distribution-server-%s.key", vhd->base_dir, a->domain);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0) {
			key = malloc((size_t)st.st_size + 1);
			if (key && read(fd, key, (size_t)st.st_size) == (ssize_t)st.st_size) key[st.st_size] = '\0';
			else { free(key); key = NULL; }
		}
		close(fd);
	}

	if (!ca || !crt || !key) {
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Server cert/key not found\"}\n", a->req);
		goto bail;
	}

	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"ok\",\"ca\":\"", a->req);
	json_escape_into(&tx, tx_end, ca);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\",\"cert\":\"");
	json_escape_into(&tx, tx_end, crt);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\",\"key\":\"");
	json_escape_into(&tx, tx_end, key);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "\",\"domain\":\"%s\"}\n", a->domain);

bail:
	if (ca) free(ca);
	if (crt) free(crt);
	if (key) free(key);
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
}

/*
 * Fill cr->local_msg from the cert we hold on disk for fqdn, the same
 * <base>/domains/<domain>/certs/<production|staging>/crt/<fqdn>-latest.crt
 * the acme client writes and get_dane_hash() / get_cert_remaining read.
 * vhd->acme_production is refreshed from acme_config.json first so we look
 * in the subdir the acme client is currently saving into.
 *
 * If use_local_issuer is set, cr->issuer is also taken from the local cert
 * (for probe failures, where there is no remote issuer to report).
 */
static void
fill_local_cert_status(struct vhd *vhd, const char *domain, const char *fqdn,
		       struct cert_check_result *cr, int use_local_issuer)
{
	char path[1024];
	struct stat st;
	int fd;

	lws_strncpy(cr->local_msg, "Not Found", sizeof(cr->local_msg));

	if (!domain || !domain[0] || !fqdn || !fqdn[0])
		return;

	if ((char *)strchr(domain, '/') || (char *)strstr(domain, "..") || (char *)strchr(domain, '\\') ||
	    (char *)strchr(fqdn, '/') || (char *)strstr(fqdn, "..") || (char *)strchr(fqdn, '\\'))
		return;

	refresh_acme_production(vhd);

	lws_snprintf(path, sizeof(path), "%s/domains/%s/certs/%s/crt/%s-latest.crt",
		     vhd->base_dir, domain, vhd->acme_production ? "production" : "staging", fqdn);

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		lwsl_info("%s: no local cert at %s: %d\n", __func__, path, errno);
		return;
	}

	if (!fstat(fd, &st) && st.st_size > 0) {
		uint8_t *pem = malloc((size_t)st.st_size + 1);

		if (pem) {
			if (read(fd, pem, (size_t)st.st_size) == (ssize_t)st.st_size) {
				struct lws_x509_cert *x509 = NULL;

				pem[st.st_size] = '\0';
				if (!lws_x509_create(&x509)) {
					if (!lws_x509_parse_from_pem(x509, pem, (size_t)st.st_size + 1)) {
						union lws_tls_cert_info_results lci;

						if (use_local_issuer &&
						    !lws_x509_info(x509, LWS_TLS_CERT_INFO_ISSUER_NAME, &lci, 0)) {
							lws_strncpy(cr->issuer, lci.ns.name, sizeof(cr->issuer));
						}
						if (!lws_x509_info(x509, LWS_TLS_CERT_INFO_VALIDITY_TO, &lci, 0)) {
							time_t now;

							time(&now);
							if (now > lci.time)
								lws_snprintf(cr->local_msg, sizeof(cr->local_msg), "Expired");
							else
								lws_snprintf(cr->local_msg, sizeof(cr->local_msg), "%d days",
									     (int)((lci.time - now) / (24 * 3600)));
						} else
							lws_strncpy(cr->local_msg, "No validity", sizeof(cr->local_msg));
					} else {
						lwsl_err("%s: Failed to parse PEM at %s\n", __func__, path);
						lws_strncpy(cr->local_msg, "Parse failed", sizeof(cr->local_msg));
					}
					lws_x509_destroy(&x509);
				}
			}
			free(pem);
		}
	}
	close(fd);
}

/* on a UDS client's own thread, a whole line another thread had for it */

static void
monitor_client_handoff_cb(struct lws *wsi, void *buf, size_t len)
{
	struct pss *wpss = (struct pss *)lws_wsi_user(wsi);

	if (!wpss || !buf ||
	    wpss->tx_len + len >= sizeof(wpss->tx) - LWS_PRE)
		return;

	memcpy(&wpss->tx[LWS_PRE + wpss->tx_len], buf, len);
	wpss->tx_len += len;
	lws_callback_on_writable(wsi);
}

/*
 * Queue a cert_status line for every connected client.  The fqdn came from a
 * browser and the issuer from a remote peer's certificate, so every string is
 * escaped on the way out.
 */

static void
cert_check_report(struct vhd *vhd, const struct cert_check_info *cci,
		  int status_err, const char *msg, const char *issuer,
		  int use_local_issuer)
{
	char e_fqdn[256], e_msg[384], e_local[192], e_issuer[256], json[1280];
	struct cert_check_result cr;
	char *colon;
	int n;

	memset(&cr, 0, sizeof(cr));
	lws_strncpy(cr.fqdn, cci->fqdn, sizeof(cr.fqdn));
	colon = strchr(cr.fqdn, ':');
	if (colon)
		*colon = '\0';
	cr.port = cci->port;
	lws_strncpy(cr.issuer, issuer ? issuer : "Unknown", sizeof(cr.issuer));
	fill_local_cert_status(vhd, cci->domain, cr.fqdn, &cr, use_local_issuer);

	lws_json_purify(e_fqdn, cr.fqdn, (int)sizeof(e_fqdn), NULL);
	lws_json_purify(e_msg, msg, (int)sizeof(e_msg), NULL);
	lws_json_purify(e_local, cr.local_msg, (int)sizeof(e_local), NULL);
	lws_json_purify(e_issuer, cr.issuer, (int)sizeof(e_issuer), NULL);

	n = lws_snprintf(json, sizeof(json), "{\"req\":\"cert_status\","
			 "\"subdomain\":\"%s\",\"port\":%d,\"status\":\"%s\","
			 "\"msg\":\"%s\",\"local_msg\":\"%s\",\"issuer\":\"%s\"}\n",
			 e_fqdn, cr.port, status_err ? "error" : "ok", e_msg,
			 e_local, e_issuer);
	if ((size_t)n >= sizeof(json) - 1)
		/* only a whole line may be queued */
		return;

	/* the clients are on any thread: each queues it on its own */
	lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++++++ vhd */
	lws_start_foreach_dll(struct lws_dll2 *, p, lws_dll2_get_head(&vhd->clients)) {
		struct pss *wpss = lws_container_of(p, struct pss, list);

		if (lws_wsi_handoff(wpss->wsi, monitor_client_handoff_cb, json,
				    (size_t)n))
			lwsl_wsi_warn(wpss->wsi, "unable to queue cert_status");
	} lws_end_foreach_dll(p);
	lws_pthread_mutex_unlock(&vhd->lock); /* ----------------------- vhd */
}

/* report the certificate the peer presented on the probe wsi */

static void
cert_check_report_peer(struct vhd *vhd, struct lws *wsi,
		       const struct cert_check_info *cci)
{
	union lws_tls_cert_info_results ci;
	char msg[64], issuer[128];
	time_t now;

	if (lws_tls_peer_cert_info(wsi, LWS_TLS_CERT_INFO_VALIDITY_TO, &ci, 0)) {
		cert_check_report(vhd, cci, 1, "No cert info", NULL, 0);
		return;
	}

	time(&now);
	if (now > ci.time)
		lws_strncpy(msg, "Expired", sizeof(msg));
	else
		lws_snprintf(msg, sizeof(msg), "%d days",
			     (int)((ci.time - now) / (24 * 3600)));

	issuer[0] = '\0';
	if (!lws_tls_peer_cert_info(wsi, LWS_TLS_CERT_INFO_ISSUER_NAME, &ci, 0))
		lws_strncpy(issuer, ci.ns.name, sizeof(issuer));

	cert_check_report(vhd, cci, 0, msg, issuer[0] ? issuer : NULL, 0);
}

/*
 * Every way a probe ends comes here: report the peer's certificate, or @err,
 * and destroy the probe.
 */

static void
cert_check_finish(struct vhd *vhd, struct lws *wsi,
		  struct cert_check_info *cci, const char *err)
{
	if (cci->in_connect) {
		/*
		 * Still inside lws_client_connect_via_info(), which may yet
		 * return NULL: leave the probe for its caller to finish
		 */
		if (err != cci->err)
			lws_strncpy(cci->err, err ? err : "Connection failed",
				    sizeof(cci->err));
		cci->failed_early = 1;
		if (wsi)
			lws_set_opaque_user_data(wsi, NULL);

		return;
	}

	if (vhd) {
		if (err)
			cert_check_report(vhd, cci, 1, err, NULL, 1);
		else
			cert_check_report_peer(vhd, wsi, cci);
	}

	cci->magic = 0;
	free(cci);
	if (wsi)
		lws_set_opaque_user_data(wsi, NULL);
}

static void
handle_req_check_cert(struct vhd *vhd, struct pss *root_pss, struct monitor_req_args *a)
{
	struct lws_client_connect_info i;
	memset(&i, 0, sizeof(i));
	i.context = vhd->context;
	struct lws_vhost *vh = lws_get_vhost_by_name(vhd->context, "root-monitor-dummy");
	i.vhost = vh ? vh : vhd->vhost;
	i.address = a->subdomain;
	i.port = a->port;
	/*
	 * This is a validity probe, not a trust decision: we want to
	 * report the cert the peer actually serves however broken the
	 * chain, so no cert condition may block the handshake
	 */
	i.ssl_connection = LCCSCF_ALLOW_SELFSIGNED |
			   LCCSCF_ALLOW_INSECURE |
			   LCCSCF_ALLOW_EXPIRED |
			   LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	int starttls = (a->port == 25 || a->port == 587);
	if (!starttls) i.ssl_connection |= LCCSCF_USE_SSL;
	i.alpn = "http/1.1"; i.method = "RAW"; i.path = "/"; i.host = i.address; i.origin = i.address; i.protocol = "lws-dht-dnssec-monitor";
	struct cert_check_info *cci = malloc(sizeof(*cci));
	if (!cci)
		return;

	memset(cci, 0, sizeof(*cci));
	cci->magic = CERT_CHECK_MAGIC;
	lws_strncpy(cci->fqdn, a->subdomain, sizeof(cci->fqdn));
	lws_strncpy(cci->domain, a->domain, sizeof(cci->domain));
	cci->port = a->port;
	cci->starttls_state = starttls ? 1 : 0;
	i.opaque_user_data = cci;

	cci->in_connect = 1;
	struct lws *wsi = lws_client_connect_via_info(&i);
	cci->in_connect = 0;

	if (cci->failed_early)
		/* the wsi is gone or going, and no longer points to cci */
		cert_check_finish(vhd, NULL, cci, cci->err);
	else if (!wsi)
		cert_check_finish(vhd, NULL, cci, "Connection failed");
}

static const struct monitor_req_map {
	const char *name;
	monitor_req_handler_t cb;
} req_map[] = {
	{ "status", handle_req_status },
	{ "reset_dist_pki", handle_req_reset_dist_pki },
	{ "get_domains", handle_req_get_domains },
	{ "get_ip_inventory", handle_req_get_ip_inventory },
	{ "create_domain", handle_req_create_domain },
	{ "delete_domain", handle_req_delete_domain },
	{ "get_zone", handle_req_get_zone },
	{ "update_zone", handle_req_update_zone },
	{ "get_tls", handle_req_get_tls },
	{ "get_all_tls", handle_req_get_all_tls },
	{ "create_tls", handle_req_create_tls },
	{ "delete_tls", handle_req_delete_tls },
	{ "save_auth_key", handle_req_save_auth_key },
	{ "get_auth_key", handle_req_get_auth_key },
	{ "save_cert", handle_req_save_cert },
	{ "save_key", handle_req_save_key },
	{ "save_dns_challenge", handle_req_save_dns_challenge },
	{ "cleanup_dns_challenge", handle_req_cleanup_dns_challenge },
	{ "get_ipv6_suffix", handle_req_get_ipv6_suffix },
	{ "set_ipv6_suffix", handle_req_set_ipv6_suffix },
	{ "get_acme_config", handle_req_get_acme_config },
	{ "set_acme_config", handle_req_set_acme_config },
	{ "set_domain_acme", handle_req_set_domain_acme },
	{ "get_acme_profiles", handle_get_acme_profiles_wrapper },
	{ "get_acme_log", handle_req_get_acme_log },
	{ "trigger_resign", handle_req_trigger_resign },
	{ "update_whois", handle_req_update_whois },
	{ "regen_keys", handle_req_regen_keys },
	{ "provisioning_bundle", handle_req_provisioning_bundle },
	{ "download_dist_ca", handle_req_download_dist_ca },
	{ "download_dist_server", handle_req_download_dist_server },
	{ "get_dist_server_domain", handle_req_get_dist_server_domain },
	{ "set_dist_server_domain", handle_req_set_dist_server_domain },
	{ "check_cert", handle_req_check_cert },
	{ "get_cert_validity", handle_req_get_cert_validity },
	{ "get_csr", handle_req_get_csr },
	{ "csr_issued", handle_req_csr_issued },
	{ "csr_renew", handle_req_csr_renew },
	{ "set_tls_client_key", handle_req_set_tls_client_key }
};

static void
handle_monitor_request(struct vhd *vhd, struct pss *root_pss, const char *in, size_t len)
{
	struct monitor_req_args a;
	struct lejp_ctx jctx;
	char *tx = (char *)&root_pss->tx[LWS_PRE + root_pss->tx_len];
	char *tx_end = (char *)root_pss->tx + sizeof(root_pss->tx);
	const size_t req_map_size = LWS_ARRAY_SIZE(req_map);
	int n;

	/*
	 * Responses from every request that arrived in one read accumulate
	 * into this one shared tx buffer, and every composer here saturates
	 * rather than growing it.  Starting a response with too little room
	 * left would emit a truncated line into the newline-framed IPC
	 * stream, so drop the request instead; this also guarantees the
	 * handlers see tx < tx_end, ie their lws_ptr_diff_size_t(tx_end, tx)
	 * cannot underflow to a huge size_t
	 */
	if (root_pss->tx_len + MONITOR_TX_MIN_ROOM >= sizeof(root_pss->tx) - LWS_PRE) {
		lwsl_notice("%s: IPC tx buffer full, request dropped\n", __func__);
		return;
	}

	memset(&a, 0, sizeof(a));
	lejp_construct(&jctx, monitor_req_cb, &a, monitor_req_paths, LWS_ARRAY_SIZE(monitor_req_paths));
	int m = lejp_parse(&jctx, (uint8_t *)in, (int)len);
	lejp_destruct(&jctx);

	// lwsl_debug("[INSTRUMENT] handle_monitor_request: executed lejp_parse. len: %d, rc: %d. String: '%.*s'\n", (int)len, m, (int)len, in);

	if (m < 0 && m != LEJP_REJECT_UNKNOWN) {
		lwsl_notice("[INSTRUMENT] handle_monitor_request: JSON parser failed! Error %d, len %d, in:\n%.*s\n", m, (int)len, (int)len, in);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"unknown\",\"status\":\"error\",\"msg\":\"JSON parse failed: %d\"}\n", m);
		goto done;
	}

	if (!a.req[0]) {
		lwsl_notice("[INSTRUMENT] handle_monitor_request: Missing 'req' parameter in JSON payload!\n");
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"status\":\"error\",\"msg\":\"Missing req\"}\n");
		goto done;
	}

	/*
	 * a.req is echoed back into most of the composed responses below, and
	 * lejp has already turned any \" or \n escapes in it into real bytes.
	 * The IPC stream is newline-framed, so restrict it to the alphabet the
	 * request names in req_map actually use: then no echo of it can close
	 * the JSON string, inject a member or start a forged response line
	 */
	for (n = 0; a.req[n]; n++)
		if (!((a.req[n] >= 'a' && a.req[n] <= 'z') ||
		      (a.req[n] >= 'A' && a.req[n] <= 'Z') ||
		      (a.req[n] >= '0' && a.req[n] <= '9') ||
		      a.req[n] == '_' || a.req[n] == '-')) {
			lwsl_notice("%s: Rejecting malformed req string\n", __func__);
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"unknown\",\"status\":\"error\",\"msg\":\"Invalid req\"}\n");
			goto done;
		}

	lwsl_debug("[INSTRUMENT] handle_monitor_request: Routed valid requested endpoint: '%s'\n", a.req);

	switch (monitor_ipc_authorize(vhd->context, &vhd->auth_jwk, a.jwt,
				      a.req)) {
	case MON_IPC_AUTH_OK:
		break;
	case MON_IPC_AUTH_NOT_PERMITTED:
		/* authenticated, so it knows what it asked for */
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Not permitted\"}\n", a.req);
		goto done;
	default:
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"status\":\"error\",\"msg\":\"Authentication Failed\"}\n");
		goto done;
	}

	/* Prevent path traversal attacks */
	if ((char *)strchr(a.domain, '/') || (char *)strstr(a.domain, "..") || (char *)strchr(a.subdomain, '/') || (char *)strstr(a.subdomain, "..")) {
		lwsl_debug("[INSTRUMENT] handle_monitor_request: Path traversal parameters detected\n");
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Invalid chars in domain\"}\n", a.req);
		goto done;
	}

	/*
	 * domain / subdomain become directory names and are interpolated into
	 * responses and config files, so they must be syntactically valid DNS
	 * names: this rejects quote-bearing and other hostile strings that the
	 * traversal-only check above lets through
	 */
	if ((a.domain[0] && !lws_dht_valid_domain_name(a.domain)) ||
	    (a.subdomain[0] && !lws_dht_valid_domain_name(a.subdomain))) {
		lwsl_notice("%s: Rejecting malformed domain/subdomain string\n", __func__);
		tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Invalid domain name\"}\n", a.req);
		goto done;
	}

	/*
	 * suffix is an IPv6 interface identifier that set_ipv6_suffix stores
	 * verbatim and get_ipv6_suffix hands back to every admin's browser:
	 * hex digits and ':' are its whole legal alphabet, and restricting it
	 * here stops a stored quote or newline injecting JSON members or whole
	 * forged response lines into the shared UI stream
	 */
	for (n = 0; a.suffix[n]; n++)
		if (!((a.suffix[n] >= '0' && a.suffix[n] <= '9') ||
		      (a.suffix[n] >= 'a' && a.suffix[n] <= 'f') ||
		      (a.suffix[n] >= 'A' && a.suffix[n] <= 'F') ||
		      a.suffix[n] == ':')) {
			lwsl_notice("%s: Rejecting malformed ipv6 suffix\n", __func__);
			tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Invalid suffix\"}\n", a.req);
			goto done;
		}

	for (size_t i = 0; i < req_map_size; i++) {
		if (!strcmp(a.req, req_map[i].name)) {
			/* Enforce domain param if required by the handler */
			if (i > 0 && !a.domain[0] &&
				strcmp(req_map[i].name, "status") &&
				strcmp(req_map[i].name, "get_domains") &&
				strcmp(req_map[i].name, "get_ip_inventory") &&
				strcmp(req_map[i].name, "get_ipv6_suffix") &&
				strcmp(req_map[i].name, "set_ipv6_suffix") &&
				strcmp(req_map[i].name, "get_all_tls") &&
				strcmp(req_map[i].name, "get_acme_config") &&
				strcmp(req_map[i].name, "set_acme_config") &&
				strcmp(req_map[i].name, "get_acme_profiles") &&
				strcmp(req_map[i].name, "get_acme_log") &&
				strcmp(req_map[i].name, "get_dist_server_domain") &&
				strcmp(req_map[i].name, "set_dist_server_domain") &&
				strcmp(req_map[i].name, "reset_dist_pki") &&
				strcmp(req_map[i].name, "download_dist_ca")) {
				lwsl_notice("[INSTRUMENT] handle_monitor_request: Missing required 'domain' param for %s\n", a.req);
				tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"%s\",\"status\":\"error\",\"msg\":\"Missing arguments\"}\n", a.req);
				goto done;
			}
			lwsl_debug("[INSTRUMENT] handle_monitor_request: Calling map callback...\n");
			req_map[i].cb(vhd, root_pss, &a);
			lwsl_debug("[INSTRUMENT] handle_monitor_request: Callback generated response size %d\n", (int)root_pss->tx_len);
			goto done_free;
		}
	}

	lwsl_notice("[INSTRUMENT] handle_monitor_request: Unknown request parameter '%s'\n", a.req);
	tx += lws_snprintf(tx, lws_ptr_diff_size_t(tx_end, tx), "{\"req\":\"unknown\",\"status\":\"error\",\"msg\":\"Unknown req %s\"}\n", a.req);

done:
	root_pss->tx_len = lws_ptr_diff_size_t(tx, (char *)&root_pss->tx[LWS_PRE]);
done_free:
	if (a.zone_buf) free(a.zone_buf);
}

static void
connect_retry_cb(lws_sorted_usec_list_t *sul)
{
	struct pss *pss = lws_container_of(sul, struct pss, sul);
	struct vhd *vhd = (struct vhd *)lws_protocol_vh_priv_get(lws_get_vhost(pss->wsi), lws_get_protocol(pss->wsi));


	if (!monitor_root_active(vhd))
		return;

	struct lws_client_connect_info i;
	char uds_path[1024];

	memset(&i, 0, sizeof(i));
	i.method = "RAW";
	i.context = vhd->context;
	i.vhost = lws_get_vhost(pss->wsi);

	/* LWS client connection paths prefix with '+' for Unix Domain Socket */
	lws_snprintf(uds_path, sizeof(uds_path), "+%s", vhd->uds_path);
	i.address = uds_path;
	i.port = 0;
	i.host = "localhost";
	i.origin = "localhost";
	i.method = "RAW";
	i.local_protocol_name = "lws-dht-dnssec-monitor";
	i.opaque_user_data = pss;
	i.pwsi = &pss->cwsi;

	if (!lws_client_connect_via_info(&i)) {
		pss->cwsi = NULL;
		if (++pss->retry_count < 20) {
			lwsl_notice("dnssec_monitor: %s: UDS connection delayed, retrying (%d/20)\n", __func__, pss->retry_count);
			/*
			 * On the browser leg's service thread, like the first
			 * try from its ESTABLISHED, so the onward connection is
			 * on that thread too, and closing the leg is ours
			 */
			lws_sul_schedule(vhd->context, lws_get_tsi(pss->wsi),
					 &pss->sul, connect_retry_cb,
					 250 * LWS_US_PER_MS);
		} else {
			lwsl_err("dnssec_monitor: %s: failed to connect UI WS proxy to UDS server after retries\n", __func__);
			lws_wsi_close(pss->wsi, LWS_TO_KILL_ASYNC);
		}
	}
}

static int
callback_dht_dnssec_monitor(struct lws *wsi, enum lws_callback_reasons reason,
			    void *user, void *in, size_t len)
{
	struct pss *pss = (struct pss *)user;
	struct lws_vhost *vhost = lws_get_vhost(wsi);
	const struct lws_protocols *protocol = lws_get_protocol(wsi);
	struct vhd *vhd = (struct vhd *)lws_protocol_vh_priv_get(vhost, protocol);

	if (!vhd) {
		struct lws_context *cx = lws_get_context(wsi);
		if (cx) {
			struct lws_vhost *uds_vh = lws_get_vhost_by_name(cx, "dnssec_monitor_uds");
			if (uds_vh) {
				const struct lws_protocols *uds_prot = lws_vhost_name_to_protocol(uds_vh, "lws-dht-dnssec-monitor");
				if (uds_prot)
					vhd = (struct vhd *)lws_protocol_vh_priv_get(uds_vh, uds_prot);
			}
		}
	}

	const struct lws_protocol_vhost_options *pvo;

	switch (reason) {

	case LWS_CALLBACK_PROTOCOL_INIT:
		{
			struct lws_context *cx = lws_get_context(wsi);
			const char *p = lws_cmdline_option_cx(cx, "--lws-dht-dnssec-monitor-root");

			if (!p && !in)
				return 0;

			lwsl_vhost_notice(vhost, "dnssec_monitor: PROTOCOL_INIT called!\n");


			/* Root monitor spawned proxy branch */
			if (p) {
				/* Yes, we are the root spawned UDS process! */
				lwsl_notice("%s: Started as UDS root monitor\n", __func__);

				/* Privileges are seamlessly restricted via native LWS framework policies securely dropping after UDS setup */

				if (strcmp(lws_get_vhost_name(vhost), "dnssec_monitor_uds")) {
					const char *uds_path = lws_cmdline_option_cx(cx, "--uds-path");
					if (!uds_path) uds_path = "/var/run/lws-dnssec-monitor.sock";

					struct lws_vhost *vh = lws_get_vhost_by_name(cx, "dnssec_monitor_uds");
					if (!vh) {
						struct lws_context_creation_info info;
						memset(&info, 0, sizeof(info));
						info.vhost_name = "dnssec_monitor_uds";
						info.port = 0; /* raw socket UDS */
						info.options = LWS_SERVER_OPTION_UNIX_SOCK | LWS_SERVER_OPTION_ONLY_RAW;
						info.iface = uds_path;

						const char *uds_perms = lws_cmdline_option_cx(cx, "--uds-perms");
						if (uds_perms)
							info.unix_socket_perms = uds_perms;

						static const struct lws_protocols *pprotocols[] = {
							&lws_dht_dnssec_monitor_protocols[1],
							&lws_dht_dnssec_monitor_protocols[2],
							NULL
						};
						info.pprotocols = pprotocols;

						unlink(uds_path);
						vh = lws_create_vhost(cx, &info);
						if (!vh) {
							lwsl_err("%s: Failed to create UDS vhost on %s\n", __func__, uds_path);
							return -1;
						}
						lwsl_notice("%s: Created UDS vhost on %s\n", __func__, uds_path);

						const struct lws_protocols *uds_prot = lws_vhost_name_to_protocol(vh, "lws-dht-dnssec-monitor");
						if (uds_prot && !lws_protocol_vh_priv_get(vh, uds_prot)) {
							vhd = lws_protocol_vh_priv_zalloc(vh, uds_prot, sizeof(*vhd));
							if (vhd) {
								lwsl_notice("%s: Successfully allocated vhd on %s\n", __func__, lws_get_vhost_name(vh));
								vhd->context = cx;
								vhd->vhost = vh;
								lws_pthread_mutex_init(&vhd->lock);
								monitor_root_set_active(vhd, 1);

								{
									lws_system_policy_t *policy;
									if (lws_system_parse_policy(cx, "/etc/lwsws/policy", &policy)) {
										lwsl_vhost_notice(vh, "dnssec_monitor: couldn't parse policy.");
										return -1;
									}
									vhd->base_dir = strdup(policy->dns_base_dir);
									lws_system_policy_free(policy);
								}

								vhd->uds_path = uds_path;
								monitor_sign_validity_load(vhd, (const struct lws_protocol_vhost_options *)in);

								/*
								 * --uds-perms is "<our uid>:<lwsws gid>",
								 * the group lwsws needs to get into the
								 * domain dirs with, see monitor_mkdir_domain()
								 */
								vhd->proxy_uid = (uid_t)-1;
								vhd->proxy_gid = (gid_t)-1;
								{
									const char *col = uds_perms ? strchr(uds_perms, ':') : NULL;

									if (!col || lws_plat_group_to_gid(col + 1, &vhd->proxy_gid)) {
										lwsl_warn("%s: no lwsws group in --uds-perms, lwsws will not see new domains\n", __func__);
										vhd->proxy_gid = (gid_t)-1;
									}
								}

								/*
								 * stdin is the proxy's control channel, see
								 * monitor-extip.c: its first line is the
								 * UDS IPC auth token, which arrives with the
								 * event loop running like everything after it
								 */
#if !defined(WIN32)
								{
									lws_adopt_desc_t ad;

									memset(&ad, 0, sizeof(ad));
									ad.vh = vh;
									ad.type = LWS_ADOPT_RAW_FILE_DESC;
									ad.fd.filefd = 0;
									ad.vh_prot_name = "lws-dht-dnssec-monitor-ctl";
									ad.opaque = vhd;
									if (!lws_adopt_descriptor_vhost_via_info(&ad))
										lwsl_err("%s: unable to adopt the proxy control channel\n", __func__);
								}
#endif

								/* Borrow ops from the invoking vhost that originally had it configured */
								const struct lws_protocols *prot = lws_vhost_name_to_protocol(vhost, "lws-dht-dnssec");
								if (!prot) {
									struct lws_vhost *vhdflt = lws_get_vhost_by_name(cx, "default");
									if (vhdflt)
										prot = lws_vhost_name_to_protocol(vhdflt, "lws-dht-dnssec");
								}
								if (prot && prot->user)
									vhd->ops = (const struct lws_dht_dnssec_ops *)prot->user;

								if (vhd->ops) {
									char scan_path[1024];
									lws_snprintf(scan_path, sizeof(scan_path), "%s/domains", vhd->base_dir);

									/* Guarantee absolute discovery independently of Unix kernel notify boundaries */
									lws_sul_schedule(vhd->context, 0, &vhd->sul_timer, dnssec_monitor_expiry_timer_cb, 1 * LWS_US_PER_SEC);
									lws_sul_schedule(vhd->context, 0, &vhd->sul_fast_timer, dnssec_monitor_fast_timer_cb, 5 * LWS_US_PER_SEC);

									/* country geolocation CSVs for the inventory map */
									lws_sul_schedule(vhd->context, 0, &vhd->sul_geo, inv_geo_timer_cb, 15 * LWS_US_PER_SEC);

#if defined(LWS_WITH_DIR)
									vhd->dn = lws_dir_notify_create(cx, scan_path, dir_notify_cb, vhd);
									if (!vhd->dn)
										lwsl_err("%s: Failed to attach lws_dir_notify to %s\n", __func__, scan_path);
#endif
								} else {
									lwsl_err("%s: Skipped scheduling timer on %s because vhd->ops is NULL!\n", __func__, lws_get_vhost_name(vh));
								}
							} else {
								lwsl_err("%s: FAILED to allocate vhd on %s\n", __func__, lws_get_vhost_name(vh));
							}
						}
					}
					return 0;
				}

				/* We are called for dnssec_monitor_uds directly (e.g. organically by lws), we safely ignore since we already initialized it! */
				return 0;

				return 0;
			}

			/* Do not spawn root daemon if we are just a stub process */
			if (lws_cmdline_option_cx(cx, "--lws-stub"))
				return 0;

			/* Fast path: Prevent duplicate instantiation */
			if (lws_protocol_vh_priv_get(vhost, protocol))
				return 0;

			vhd = lws_protocol_vh_priv_zalloc(vhost, protocol, sizeof(*vhd));
			if (!vhd)
				return -1;

			vhd->context = lws_get_context(wsi);
			vhd->vhost = vhost;
			lws_pthread_mutex_init(&vhd->lock);
			/* Load standard PVOs */
			const char *uid = "0", *gid = "0";

			if ((pvo = lws_pvo_search(in, "base-dir")))
				vhd->base_dir = strdup(pvo->value);
			else
				vhd->base_dir = strdup("/etc/dnssec");

			if ((pvo = lws_pvo_search(in, "uds-path")))
				vhd->uds_path = pvo->value;
			if ((pvo = lws_pvo_search(in, "uid")))
				uid = pvo->value;
			if ((pvo = lws_pvo_search(in, "gid")))
				gid = pvo->value;

			if ((pvo = lws_pvo_search(in, "cookie-name")))
				lws_strncpy(vhd->cookie_name, pvo->value, sizeof(vhd->cookie_name));
			else
				lws_strncpy(vhd->cookie_name, "auth_session", sizeof(vhd->cookie_name));

			if ((pvo = lws_pvo_search(in, "origin-allow")))
				vhd->origin_allow = pvo->value;

			if ((pvo = lws_pvo_search(in, "jwk_path")))
				lws_strncpy(vhd->jwk_path, pvo->value, sizeof(vhd->jwk_path));
			else
				lws_strncpy(vhd->jwk_path, "/var/db/lws-auth.jwk", sizeof(vhd->jwk_path));

			if (lws_jwk_load(&vhd->jwk, vhd->jwk_path, NULL, NULL))
				lwsl_err("%s: Failed to load JWK from %s\n", __func__, vhd->jwk_path);

			if (!vhd->base_dir) {
				lwsl_err("%s: base-dir pvo is required\n", __func__);
				return -1;
			}
			if (!vhd->uds_path)
				vhd->uds_path = "/var/run/lws-dnssec-monitor.sock";

			monitor_sign_validity_load(vhd, in);

			/* Locate the operational ops struct off the prerequisite plugin */
			const struct lws_protocols *prot = lws_vhost_name_to_protocol(vhd->vhost, "lws-dht-dnssec");
			if (!prot) {
				struct lws_vhost *vhdflt = lws_get_vhost_by_name(vhd->context, "default");
				if (vhdflt)
					prot = lws_vhost_name_to_protocol(vhdflt, "lws-dht-dnssec");
			}
			if (!prot || !prot->user) {
				lwsl_err("%s: prerequisite protocol lws-dht-dnssec is missing or has no ops exported! DHT sync will be bypassed.\n", __func__);
			} else {
				vhd->ops = (const struct lws_dht_dnssec_ops *)prot->user;
			}

			vhd->smd_peer = lws_smd_register(vhd->context, vhd, 0,
					LWSSMDCL_NETWORK | LWSSMDCL_CERTS, smd_cb);

			lwsl_notice("%s: initialized monitor proxy (base-dir: %s, uds-path: %s)\n", __func__, vhd->base_dir, vhd->uds_path);

			/* Spawn the root monitor process */
			struct lws_spawn_piped_info spawn_info;
			memset(&spawn_info, 0, sizeof(spawn_info));

			static const char *exec_array[15];
			static char arg_uds[1024];
			static char arg_uid[128];
			static char arg_gid[128];
			static char arg_proxy_perms[128];
			int n = 0;
			/* Rely on the original host application executable context path instead of
			 * guessing paths. `argv[0]` guarantees relative/absolute execution fidelity. */
#if defined(__linux__)
			static char plat_exe_buf[256];
#endif
			const char *exe_path = lws_cmdline_option_cx_argv0(vhd->context);

			if (!exe_path || exe_path[0] != '/') {
#if defined(__linux__)
				int m = (int)readlink("/proc/self/exe", plat_exe_buf, sizeof(plat_exe_buf) - 1);
				if (m > 0) {
					plat_exe_buf[m] = '\0';
					exe_path = plat_exe_buf;
				} else
#endif
				{
					exe_path = "/usr/local/bin/lwsws";
				}
			}

			if ((pvo = lws_pvo_search(in, "exe-path")))
				exe_path = pvo->value;

			exec_array[n++] = exe_path;
			exec_array[n++] = "--lws-dht-dnssec-monitor-root";

			const char *conf_dir = lws_cmdline_option_cx(vhd->context, "-c");
			if (conf_dir) {
				exec_array[n++] = "-c";
				exec_array[n++] = conf_dir;
			}

			const char *debug_lvl = lws_cmdline_option_cx(vhd->context, "-d");
			if (debug_lvl) {
				exec_array[n++] = "-d";
				exec_array[n++] = debug_lvl;
			}


			/* no --base-dir needed since the root spawnee will look up the policy itself! */
			if (vhd->uds_path) {
				lws_snprintf(arg_uds, sizeof(arg_uds), "--uds-path=%s", vhd->uds_path);
				exec_array[n++] = arg_uds;
			}
			uid_t target_uid = 0;
			if (uid) {
				if (!lws_plat_user_to_uid(uid, &target_uid))
					lws_snprintf(arg_uid, sizeof(arg_uid), "--uid=%u", (unsigned int)target_uid);
				else
					lws_snprintf(arg_uid, sizeof(arg_uid), "--uid=%s", uid);
				exec_array[n++] = arg_uid;
			}

			gid_t target_gid = 0;
			if (gid) {
				if (!lws_plat_group_to_gid(gid, &target_gid))
					lws_snprintf(arg_gid, sizeof(arg_gid), "--gid=%u", (unsigned int)target_gid);
				else
					lws_snprintf(arg_gid, sizeof(arg_gid), "--gid=%s", gid);
				exec_array[n++] = arg_gid;
			}

			uid_t eff_uid;
			gid_t eff_gid;
			lws_get_effective_uid_gid(vhd->context, &eff_uid, &eff_gid);

			if (uid && !lws_plat_user_to_uid(uid, &target_uid))
				lws_snprintf(arg_proxy_perms, sizeof(arg_proxy_perms), "--uds-perms=%u:%u", (unsigned int)target_uid, (unsigned int)eff_gid);
			else
				lws_snprintf(arg_proxy_perms, sizeof(arg_proxy_perms), "--uds-perms=%s:%u", uid ? uid : "lwsws-priv", (unsigned int)eff_gid);

			exec_array[n++] = arg_proxy_perms;

			for (int i = 0; i < n; i++)
				lwsl_notice("%s: exec_array[%d]: '%s'\n", __func__, i, exec_array[i]);

			if (exec_array[0]) {
				/* Generate secure HS256 auth token for UDS */
				uint8_t rand[MON_AUTH_KEY_LEN];

				if (lws_get_random(vhd->context, rand, sizeof(rand)) !=
								sizeof(rand) ||
				    monitor_auth_key_set(vhd, rand)) {
					lws_explicit_bzero(rand, sizeof(rand));
					lwsl_err("%s: unable to create the IPC key\n",
						 __func__);
					return -1;
				}
				lws_explicit_bzero(rand, sizeof(rand));

				lws_system_blob_t *b = lws_system_get_blob(vhd->context, LWS_SYSBLOB_TYPE_EXT_AUTH1, 0);
				if (b) {
					lws_system_blob_direct_set(b, (uint8_t *)vhd->auth_token, strlen(vhd->auth_token));
				}

				/* the token goes over the stdin pipe, not argv where ps can see it */
				exec_array[n++] = NULL;

				spawn_info.exec_array = exec_array;
				spawn_info.timeout_us = 0; /* runs forever */
				spawn_info.plsp = &vhd->lsp;
				/*
				 * lws_spawn_reap() hands .opaque to .reap_cb:
				 * without it the callback dereferences NULL in
				 * the parent as soon as the child exits
				 */
				spawn_info.opaque = vhd;
				spawn_info.reap_cb = lws_dht_dnssec_monitor_reap_cb;
				spawn_info.protocol_name = "lws-dht-dnssec-stdwsi";
				spawn_info.vh = vhd->vhost;

				lwsl_notice("dnssec_monitor: Executing root process: %s\n", exec_array[0]);

				vhd->lsp = lws_spawn_piped(&spawn_info);
				if (!vhd->lsp) {
					lwsl_err("%s: Failed to spawn root monitor process\n", __func__);
					return -1;
				}

				lws_filefd_type stdin_fd = lws_spawn_get_fd_stdxxx(vhd->lsp, 0);
#if defined(WIN32)
				if (stdin_fd) {
					char token_buf[140];
					DWORD bw;
					lws_snprintf(token_buf, sizeof(token_buf), "%s\n", vhd->auth_token);
					if (!WriteFile(stdin_fd, token_buf, (DWORD)strlen(token_buf), &bw, NULL)) {
						lwsl_err("%s: Failed dropping token via stdin pipe\n", __func__);
					}
				}
#else
				if (stdin_fd >= 0) {
					char token_buf[140];
					int tl = lws_snprintf(token_buf, sizeof(token_buf), "%s\n", vhd->auth_token);

					/* far below PIPE_BUF, so the nonblocking write is all or nothing */
					if (write(stdin_fd, token_buf, (size_t)tl) != (ssize_t)tl)
						lwsl_err("%s: Failed dropping token via stdin pipe\n", __func__);
					lws_explicit_bzero(token_buf, sizeof(token_buf));
				}
#endif
				monitor_root_set_active(vhd, 1);
				lwsl_notice("%s: Spawned root monitor process successfully\n", __func__);

				/* in case the DHT already reported them */
				monitor_ctl_forward_ext_ips(vhd);

				/* Engage parent monitor to execute DHT publications off completed JWS child drops cleanly */
				vhd->proxy_uid = (uid_t)-1;
				vhd->proxy_gid = (gid_t)-1;
				const char *uid_opt = lws_cmdline_option_cx(vhd->context, "--uid");
				if (uid_opt && lws_plat_user_to_uid(uid_opt, &vhd->proxy_uid)) {
					lwsl_err("%s: unknown user %s\n", __func__, uid_opt);
				}
				const char *gid_opt = lws_cmdline_option_cx(vhd->context, "--gid");
				if (gid_opt && lws_plat_group_to_gid(gid_opt, &vhd->proxy_gid)) {
					lwsl_err("%s: unknown group %s\n", __func__, gid_opt);
				}

				generate_dist_pki(vhd);

				lws_sul_schedule(vhd->context, 0, &vhd->sul_timer, parent_dnssec_monitor_timer_cb, 5 * LWS_US_PER_SEC);

				/* registry whois is fetched here, and stored by root */
				if (monitor_whois_start(vhd))
					lwsl_err("%s: unable to start whois refresh\n", __func__);
			} else {
				lwsl_err("%s: Cannot spawn argv[0] because it is NULL\n", __func__);
			}
		}
		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		/* Only tear down if this vhost natively owns the vhd */
		vhd = (struct vhd *)lws_protocol_vh_priv_get(vhost, protocol);
		if (!vhd)
			break;
		if (vhd->smd_peer) {
			lws_smd_unregister(vhd->smd_peer);
			vhd->smd_peer = NULL;
		}
		lws_jwk_destroy(&vhd->jwk);
		lws_jwk_destroy(&vhd->auth_jwk);
		lws_explicit_bzero(vhd->auth_token, sizeof(vhd->auth_token));
		lws_sul_cancel(&vhd->sul_timer);
		lws_sul_cancel(&vhd->sul_fast_timer);
		monitor_whois_stop(vhd);
		inv_geo_destroy(vhd);
#if defined(LWS_WITH_DIR)
			if (vhd->dn) {
				lws_dir_notify_destroy(&vhd->dn);
			}
#endif
		/*
		 * The vhd, which the spawn's reap callback would be given, is
		 * about to go: let go of the spawn now.  lws asks the root
		 * process to go and goes on collecting it after the spawn is
		 * gone (G-100).  Only killing it left the spawn behind, with
		 * nothing ever collecting the child and the spawn pointing
		 * into this freed vhd.
		 */
		lws_spawn_piped_destroy(&vhd->lsp);
		monitor_root_set_active(vhd, 0);

		/*
		 * The vhd owns these lists but the entries live in pss that
		 * lws frees on its own schedule: detach them (and any sul they
		 * still have scheduled) rather than leave them pointing at an
		 * owner that is about to go away
		 */
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->ui_clients)) {
			struct pss *pss1 = lws_container_of(d, struct pss, list);

			lws_sul_cancel(&pss1->sul);
			monitor_serials_stop(pss1);
			pss1->vhd = NULL;
			lws_dll2_remove(d);
		} lws_end_foreach_dll_safe(d, d1);

		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->clients)) {
			lws_dll2_remove(d);
		} lws_end_foreach_dll_safe(d, d1);

		if (vhd->base_dir) {
			free(vhd->base_dir);
			vhd->base_dir = NULL;
		}
		lws_pthread_mutex_destroy(&vhd->lock);

		break;

	case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION:
		/*
		 * The browser UI ws is the only ws we serve, and only from the
		 * unprivileged proxy while the root process is up: anything
		 * else has nothing to talk to, and must not be let in
		 * unauthenticated to wait for the root process to come back
		 */
		if (!monitor_root_active(vhd)) {
			lwsl_notice("%s: no root process, bounced proxy UI connection\n", __func__);
			return -1;
		}
		/*
		 * The upgrade is authorized by the ambient session cookie and a
		 * ws is exempt from the same-origin policy, while SameSite=Lax
		 * still sends the cookie from any same-site page: without this,
		 * script on any sibling host of ours could drive the UI as the
		 * logged-in admin.  The UI's own page always sends our Origin.
		 */
		if (lws_http_origin_check(wsi, vhd->origin_allow,
					  LWS_HOC_REQUIRE_ORIGIN)) {
			lwsl_notice("%s: Origin is not ours, bounced proxy UI connection\n", __func__);
			return -1;
		}
		{
			struct lws_jwt_auth_info ai;
			struct lws_jwt_auth *ja;

			/* only the auth server's session tokens */
			memset(&ai, 0, sizeof(ai));
			ai.jwk		= &vhd->jwk;
			ai.cookie_name	= vhd->cookie_name;
			ai.purpose	= LWS_JWT_AUTH_PURPOSE_SSO;

			ja = lws_jwt_auth_create_via_info(wsi, &ai, NULL);
			if (!ja) {
				lwsl_notice("%s: No valid JWT found, bounced proxy UI connection\n", __func__);
				return -1;
			}
			/*
			 * lws_jwt_auth_create() documents that if no presented
			 * occurrence of the cookie is live, the first that
			 * merely verified is returned "so the caller decides
			 * what an expired token means".  Here it means no
			 * session: everything behind this gate can rewrite
			 * zones and hand out distribution private keys
			 */
			if (lws_jwt_auth_get_exp(ja) <= (uint64_t)lws_now_secs()) {
				lwsl_notice("%s: JWT session expired, bounced proxy UI connection\n", __func__);
				lws_jwt_auth_destroy(&ja);
				return -1;
			}
			int level = lws_jwt_auth_query_grant(ja, "domain-admin");
			lws_jwt_auth_destroy(&ja);
			if (level <= 0) {
				lwsl_notice("%s: JWT lacking 'domain-admin' grant, bounced proxy UI connection\n", __func__);
				return -1;
			}
		}
		break;

	case LWS_CALLBACK_ESTABLISHED:
		if (monitor_root_active(vhd)) {
			char ext_ips[sizeof(vhd->ext_ips)];

			/* We are the unprivileged proxy, and a UI WebSocket just connected.
			 * Establish onward Raw UDS connection */
			pss->magic = PSS_MAGIC;
			pss->wsi = wsi;
			pss->vhd = vhd;
			pss->retry_count = 0;

			lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++ vhd */
			lws_dll2_add_tail(&pss->list, &vhd->ui_clients);
			lws_strncpy(ext_ips, vhd->ext_ips, sizeof(ext_ips));
			lws_pthread_mutex_unlock(&vhd->lock); /* ----------- vhd */

			if (ext_ips[0])
				monitor_ui_push(pss, "{\"req\":\"extip_update\",\"data\":%s}\n",
						ext_ips);
			connect_retry_cb(&pss->sul);
		}
		break;

	case LWS_CALLBACK_CLOSED:
		/*
		 * Teardown is keyed on what ESTABLISHED actually did, not on
		 * root_process_active: the reap callback can clear that flag
		 * asynchronously between the two, and skipping the teardown
		 * would leave this pss linked on vhd->ui_clients, its sul
		 * scheduled and its cwsi's opaque pointing at it after lws has
		 * freed it
		 */
		if (pss && pss->magic == PSS_MAGIC) {
			/* no vhd: the vhd detached it as it went */
			if (pss->vhd) {
				lws_pthread_mutex_lock(&pss->vhd->lock); /* + vhd */
				lws_dll2_remove(&pss->list);
				lws_pthread_mutex_unlock(&pss->vhd->lock); /* vhd */
			}
			lws_sul_cancel(&pss->sul);
			monitor_serials_stop(pss);
			pss->vhd = NULL;
			if (pss->cwsi) {
				lws_set_opaque_user_data(pss->cwsi, NULL);
				lws_wsi_close(pss->cwsi, LWS_TO_KILL_ASYNC);
				pss->cwsi = NULL;
			}
			pss->magic = 0;
		}
		break;

	case LWS_CALLBACK_RECEIVE:
		lwsl_debug("[INSTRUMENT] LWS_CALLBACK_RECEIVE: Browser UI triggered WS message (len: %d). Proxy cwsi=%p, root_process_active=%d\n", (int)len, pss->cwsi, monitor_root_active(vhd));
		if (monitor_root_active(vhd)) {
			if (len > MONITOR_IPC_BUF_SIZE) {
				lwsl_err("%s: WS UI request too large\n", __func__);
				return -1;
			}
			/* watching the DHT is for us, not the root process */
			if (!monitor_serials_ui_req(pss, in, len))
				break;
			{
				int r = monitor_ui_local_req(lws_get_context(wsi),
						in, len,
						(char *)&pss->ui_tx[LWS_PRE + pss->ui_tx_len],
						sizeof(pss->ui_tx) - LWS_PRE - pss->ui_tx_len);

				if (r >= 0) {
					/* answered here, not by the root process */
					pss->ui_tx_len += (size_t)r;
					if (r)
						lws_callback_on_writable(wsi);
					break;
				}
			}
			char jwt_buf[1024];
			size_t jwt_len = sizeof(jwt_buf);
			unsigned long long now = (unsigned long long)lws_now_secs();
			char claims[256];
			char temp[2048];
			char *first_brace;

			/* a browser's request: see monitor-ipc-auth.c */
			lws_snprintf(claims, sizeof(claims), "{\"iss\":\"acme-ipc\",\"aud\":\"dnssec-monitor\",\"sub\":\"" MON_IPC_SUB_UI "\",\"iat\":%llu,\"nbf\":%llu,\"exp\":%llu}", now, now - 60, now + 60);

			if (!lws_jwt_sign_compact(vhd->context, &vhd->auth_jwk, "HS256", jwt_buf, &jwt_len, temp, sizeof(temp), "%s", claims)) {
				first_brace = (char *)memchr(in, '{', len);
				if (first_brace) {
					size_t offset = lws_ptr_diff_size_t(first_brace, in) + 1;
					size_t out_len = 0;
					size_t existing_len = pss->tx_len;

					if (existing_len + offset + 512 + (len - offset) + 1 >= sizeof(pss->tx) - LWS_PRE) {
						lwsl_err("%s: WS UI request dropped, tx buffer full\n", __func__);
						return -1;
					}

					memcpy(&pss->tx[LWS_PRE + existing_len], in, offset);
					out_len += offset;

					int n = lws_snprintf((char *)&pss->tx[LWS_PRE + existing_len + out_len], sizeof(pss->tx) - LWS_PRE - existing_len - out_len, "\"jwt\":\"%s\",", jwt_buf);
					out_len += (size_t)n;

					memcpy(&pss->tx[LWS_PRE + existing_len + out_len], first_brace + 1, len - offset);
					out_len += len - offset;
					pss->tx[LWS_PRE + existing_len + out_len] = '\n';
					out_len++;
					pss->tx_len += out_len;
					if (pss->cwsi)
						lws_callback_on_writable(pss->cwsi); /* Write proxy -> root */
					lwsl_debug("[INSTRUMENT] LWS_CALLBACK_RECEIVE: Enqueued proxy->root payload size %d with JWT (total: %d)\n", (int)out_len, (int)pss->tx_len);
				} else {
					goto fallback;
				}
			} else {
fallback:
				if (pss->tx_len + len + 1 < sizeof(pss->tx) - LWS_PRE) {
					memcpy(&pss->tx[LWS_PRE + pss->tx_len], in, len);
					pss->tx_len += len;
					pss->tx[LWS_PRE + pss->tx_len] = '\n';
					pss->tx_len++;
					if (pss->cwsi)
						lws_callback_on_writable(pss->cwsi); /* Write proxy -> root */
					lwsl_debug("[INSTRUMENT] LWS_CALLBACK_RECEIVE: Enqueued proxy->root payload size %d (no JWT)\n", (int)len);
				}
			}
		} else {
			lwsl_notice("[INSTRUMENT] LWS_CALLBACK_RECEIVE: ABORTED! root_active=%d\n", monitor_root_active(vhd));
		}
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		if (monitor_root_active(vhd)) {
			/*
			 * The browser takes what we send as one stream of
			 * lines, whatever the messages: so the proxy's own
			 * lines can only go when what we sent from rx, the
			 * root's lines, didn't stop partway through one
			 */
			if (pss->ui_tx_len && !pss->rx_mid_line) {
				int m = lws_write(wsi, &pss->ui_tx[LWS_PRE], pss->ui_tx_len, LWS_WRITE_TEXT);
				if (m < 0) {
					lwsl_err("%s: Failed writing to WS UI\n", __func__);
					return -1;
				}
				if (m < (int)pss->ui_tx_len) {
					memmove(&pss->ui_tx[LWS_PRE], &pss->ui_tx[LWS_PRE + m], pss->ui_tx_len - (size_t)m);
					pss->ui_tx_len -= (size_t)m;
				} else
					pss->ui_tx_len = 0;
				if (pss->ui_tx_len || pss->rx_len)
					lws_callback_on_writable(wsi);
				break;
			}
			if (pss->rx_len) {
				lwsl_debug("[INSTRUMENT] LWS_CALLBACK_SERVER_WRITEABLE: Translating %d bytes to final browser!\n", (int)pss->rx_len);
				int m = lws_write(wsi, &pss->rx[LWS_PRE], pss->rx_len, LWS_WRITE_TEXT);
				if (m < 0) {
					lwsl_err("%s: Failed writing to WS UI\n", __func__);
					return -1;
				}
				if (m)
					pss->rx_mid_line = pss->rx[LWS_PRE + m - 1] != '\n';
				if (m < (int)pss->rx_len) {
					memmove(&pss->rx[LWS_PRE], &pss->rx[LWS_PRE + m], pss->rx_len - (size_t)m);
					pss->rx_len -= (size_t)m;
					lws_callback_on_writable(wsi);
				} else {
					pss->rx_len = 0;
					if (pss->ui_tx_len && !pss->rx_mid_line)
						lws_callback_on_writable(wsi);
				}
			}
		}
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		{
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			if (magic && *magic == CERT_CHECK_MAGIC) {
				char e[128];

				lws_snprintf(e, sizeof(e), "Error: %s", in ?
					     (const char *)in : "Connection failed");
				cert_check_finish(vhd, wsi,
						  (struct cert_check_info *)magic, e);
			} else if (magic && *magic == ACME_PROFILES_MAGIC) {
				struct acme_profiles_fetch_info *afi =
					(struct acme_profiles_fetch_info *)magic;

				acme_profiles_finish(vhd, wsi, afi, in ?
						(const char *)in : "connection failed");
			} else if (magic && *magic == PSS_MAGIC) {
				struct pss *wpss = (struct pss *)magic;
				wpss->cwsi = NULL;
			} else if (magic && *magic == INV_GEO_DL_MAGIC) {
				lwsl_notice("%s: geo csv connection failed: %s\n",
					    __func__, in ? (const char *)in : "?");
				inv_geo_dl_fail((struct inv_geo_dl *)magic);
				lws_set_opaque_user_data(wsi, NULL);
			}
		}
		break;

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		{
			struct acme_profiles_fetch_info *afi = (struct acme_profiles_fetch_info *)lws_get_opaque_user_data(wsi);
			unsigned int st;

			if (afi && afi->magic == ACME_PROFILES_MAGIC &&
			    (st = lws_http_client_http_response(wsi)) != 200) {
				char e[48];

				lws_snprintf(e, sizeof(e), "HTTP %u", st);
				acme_profiles_finish(vhd, wsi, afi, e);

				return -1;
			}
		}
		{
			struct inv_geo_dl *g = (struct inv_geo_dl *)lws_get_opaque_user_data(wsi);
			unsigned int st;

			/*
			 * Redirects were already followed: anything but a 200
			 * now is an error page, not a CSV to replace ours with
			 */
			if (g && g->magic == INV_GEO_DL_MAGIC &&
			    (st = lws_http_client_http_response(wsi)) != 200) {
				lwsl_notice("%s: geo csv download got HTTP %u\n",
					    __func__, st);
				inv_geo_dl_fail(g);
				lws_set_opaque_user_data(wsi, NULL);

				return -1;
			}
		}
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		{
			/*
			 * On h1 the body is only delivered as
			 * RECEIVE_CLIENT_HTTP_READ when we pull it here (h2
			 * delivers it directly)
			 */
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			if (magic && (*magic == ACME_PROFILES_MAGIC ||
				      *magic == INV_GEO_DL_MAGIC)) {
				char buffer[2048 + LWS_PRE];
				char *px = buffer + LWS_PRE;
				int lenx = sizeof(buffer) - LWS_PRE;

				if (lws_http_client_read(wsi, &px, &lenx) < 0)
					return -1;
			}
		}
		return 0;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		{
			struct inv_geo_dl *g = (struct inv_geo_dl *)lws_get_opaque_user_data(wsi);
			if (g && g->magic == INV_GEO_DL_MAGIC) {
				if (inv_geo_dl_rx(g, in, len)) {
					lwsl_notice("%s: geo csv rx failed\n", __func__);
					inv_geo_dl_fail(g);
					lws_set_opaque_user_data(wsi, NULL);

					return -1;
				}

				return 0;
			}
		}
		{
			struct acme_profiles_fetch_info *afi = (struct acme_profiles_fetch_info *)lws_get_opaque_user_data(wsi);
			int m;

			if (afi && afi->magic == ACME_PROFILES_MAGIC &&
			    !afi->parse_ok) {
				m = lejp_parse(&afi->jctx, (const uint8_t *)in, (int)len);
				if (m < 0 && m != LEJP_CONTINUE) {
					acme_profiles_finish(vhd, wsi, afi,
						lejp_error_to_string(m));

					return -1;
				}
			}
		}
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		{
			struct inv_geo_dl *g = (struct inv_geo_dl *)lws_get_opaque_user_data(wsi);
			if (g && g->magic == INV_GEO_DL_MAGIC) {
				inv_geo_dl_complete(g);
				lws_set_opaque_user_data(wsi, NULL);

				return 0;
			}
		}
		{
			struct acme_profiles_fetch_info *afi = (struct acme_profiles_fetch_info *)lws_get_opaque_user_data(wsi);

			if (afi && afi->magic == ACME_PROFILES_MAGIC)
				acme_profiles_finish(vhd, wsi, afi, afi->parse_ok ?
						NULL : "truncated directory");
		}
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		{
			struct acme_profiles_fetch_info *afi = (struct acme_profiles_fetch_info *)lws_get_opaque_user_data(wsi);
			if (afi && afi->magic == ACME_PROFILES_MAGIC)
				acme_profiles_finish(vhd, wsi, afi,
						"connection closed early");
			else {
				struct inv_geo_dl *g = (struct inv_geo_dl *)
						lws_get_opaque_user_data(wsi);
				if (g && g->magic == INV_GEO_DL_MAGIC) {
					inv_geo_dl_fail(g);
					lws_set_opaque_user_data(wsi, NULL);
				}
			}
		}
		break;

	case LWS_CALLBACK_RAW_CONNECTED:
		{
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			if (magic && *magic == CERT_CHECK_MAGIC) {
				struct cert_check_info *cci = (struct cert_check_info *)magic;

				if (cci->starttls_state == 0 || cci->starttls_state == 4) {
					cert_check_finish(vhd, wsi, cci, NULL);
					return -1;
				}
				/* Drop STARTTLS probe rx */
				return 0;
			}
		}
		break;

	case LWS_CALLBACK_RAW_ADOPT:
		{
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			if (magic && *magic == PSS_MAGIC) {
				struct pss *wpss = (struct pss *)magic;
				lwsl_notice("%s: UDS proxy client connection established\n", __func__);
				wpss->cwsi = wsi;
				if (wpss->tx_len)
					lws_callback_on_writable(wpss->cwsi);
			} else if (!magic) {
				lwsl_notice("%s: UDS connection established to server\n", __func__);
				if (monitor_root_active(vhd)) {
					struct pss *root_pss = (struct pss *)user;
					root_pss->wsi = wsi;
					lws_pthread_mutex_lock(&vhd->lock); /* ++ vhd */
					lws_dll2_add_head(&root_pss->list, &vhd->clients);
					lws_pthread_mutex_unlock(&vhd->lock); /* - vhd */
				}
			}
		}
		break;

	case LWS_CALLBACK_RAW_RX:
		{
			void *opaque = lws_get_opaque_user_data(wsi);
			struct cert_check_info *cci = (struct cert_check_info *)opaque;
			if (cci && cci->magic == CERT_CHECK_MAGIC) {
				if (cci->starttls_state == 4 && lws_is_ssl(wsi)) {
					cert_check_finish(vhd, wsi, cci, NULL);
					return -1;
				}
				if (len < 3)
					return 0;
				if (cci->starttls_state == 1 && !strncmp((const char *)in, "220", 3)) {
					cci->starttls_state = 2; lws_callback_on_writable(wsi); return 0;
				}
				if (cci->starttls_state == 2 && !strncmp((const char *)in, "250", 3)) {
					int found_250_space = 0;
					for (size_t k = 0; k < len; k++) {
						if ((k == 0 || ((const char *)in)[k-1] == '\n') && len - k >= 4 && !strncmp((const char *)in + k, "250 ", 4)) {
							found_250_space = 1; break;
						}
					}
					if (found_250_space) { cci->starttls_state = 3; lws_callback_on_writable(wsi); }
					return 0;
				}
				if (cci->starttls_state == 3 && !strncmp((const char *)in, "220", 3)) {
					cci->starttls_state = 4;
					if (lws_tls_client_upgrade(wsi, LCCSCF_USE_SSL | LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK | LCCSCF_ALLOW_SELFSIGNED | LCCSCF_ALLOW_EXPIRED | LCCSCF_ALLOW_INSECURE) < 0) return -1;
					lws_callback_on_writable(wsi); return 0;
				}
				return 0;
			}
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			lwsl_debug("[INSTRUMENT] LWS_CALLBACK_RAW_RX: UDS channel receiving %d bytes. Is Proxy? %d\n", (int)len, magic && *magic == PSS_MAGIC);

			if (magic && *magic == CERT_CHECK_MAGIC) {
				/* Drop STARTTLS probe rx */
				return 0;
			} else if (magic && *magic == PSS_MAGIC) {
				struct pss *wpss = (struct pss *)magic;
				/* 1: Proxy Unprivileged Client: root server just replied. */
				if (wpss->rx_len + len > sizeof(wpss->rx) - LWS_PRE) return -1;
				memcpy(&wpss->rx[LWS_PRE + wpss->rx_len], in, len);
				wpss->rx_len += len;
				lws_callback_on_writable(wpss->wsi); /* trigger WS write */
				lwsl_notice("[INSTRUMENT] LWS_CALLBACK_RAW_RX (PROXY): Appended response length %d and queued browser wsi ptr %p for writing\n", (int)len, wpss->wsi);
			} else {
				struct lws_vhost *vh = lws_get_vhost(wsi);
				if (!vh || strcmp(lws_get_vhost_name(vh), "dnssec_monitor_uds") != 0) {
					/* Drop anything not explicitly accepted on the UDS channel (e.g. child stream WSIs from probes) */
					return 0;
				}

				/* 2: Root Server: UI proxy just gave us a request. */
				if (!vhd) {
					lwsl_err("%s: vhd is NULL for UDS connection!\n", __func__);
					return -1;
				}

				struct pss *root_pss = (struct pss *)user;
				/* root_pss->tx_len = 0; REMOVED to prevent overwriting batched responses */

				if (!root_pss)
					return -1;

				/*
				 * Reassembly is per-connection: a request
				 * larger than one read arrives as several
				 * RAW_RX with no newline in the earlier ones,
				 * and another UDS client serviced in between
				 * must not have its line glued onto this
				 * client's partial prefix
				 */
				if (root_pss->rx_len + len > sizeof(root_pss->rx) - LWS_PRE - 1) return -1;
				memcpy(&root_pss->rx[LWS_PRE + root_pss->rx_len], in, len);
				root_pss->rx_len += len;
				root_pss->rx[LWS_PRE + root_pss->rx_len] = '\0';

				lwsl_debug("[INSTRUMENT] LWS_CALLBACK_RAW_RX (ROOT): Processing %d bytes buffer\n", (int)root_pss->rx_len);

				char *p = (char *)&root_pss->rx[LWS_PRE];
				char *start = p;
				while (p && *p) {
					char *nl = (char *)strchr(p, '\n');
					if (nl) {
						*nl = '\0';
						if (*p) {
							handle_monitor_request(vhd, root_pss, p, strlen(p));
						}
						p = nl + 1;
						start = p;
					} else {
						break;
					}
				}

				if (start > (char *)&root_pss->rx[LWS_PRE]) {
					size_t unparsed = lws_ptr_diff_size_t((char *)&root_pss->rx[LWS_PRE + root_pss->rx_len], start);
					if (unparsed > 0) {
						memmove(&root_pss->rx[LWS_PRE], start, unparsed);
					}
					root_pss->rx_len = unparsed;
					root_pss->rx[LWS_PRE + root_pss->rx_len] = '\0';
				}

				if (root_pss->tx_len) {
					/* Tell server socket to reply */
					lws_callback_on_writable(wsi);
				}
			}
		}
		break;

	case LWS_CALLBACK_RAW_WRITEABLE:
		{
			void *opaque = lws_get_opaque_user_data(wsi);
			struct cert_check_info *cci = (struct cert_check_info *)opaque;
			if (cci && cci->magic == CERT_CHECK_MAGIC) {
				if (cci->starttls_state == 4) {
					cert_check_finish(vhd, wsi, cci, NULL);
					return -1;
				}
				char buf[256]; int n = 0;
				if (cci->starttls_state == 2) n = lws_snprintf(buf, sizeof(buf), "EHLO %s\r\n", cci->fqdn);
				else if (cci->starttls_state == 3) n = lws_snprintf(buf, sizeof(buf), "STARTTLS\r\n");
				if (n > 0 && lws_write(wsi, (unsigned char *)buf, (size_t)n, LWS_WRITE_RAW) < 0) return -1;
				return 0;
			}
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			if (magic && *magic == PSS_MAGIC) {
				struct pss *wpss = (struct pss *)magic;
				/* 1: Proxy Unprivileged Client: write queued UI data to Root Server */
				if (wpss->tx_len) {
					lwsl_notice("[INSTRUMENT] LWS_CALLBACK_RAW_WRITEABLE (PROXY): Driving %d bytes out over UDS IPC into Daemon\n", (int)wpss->tx_len);
					int m = lws_write(wsi, &wpss->tx[LWS_PRE], wpss->tx_len, LWS_WRITE_RAW);
					if (m < 0) return -1;
					if (m < (int)wpss->tx_len) {
						memmove(&wpss->tx[LWS_PRE], &wpss->tx[LWS_PRE + m], wpss->tx_len - (size_t)m);
						wpss->tx_len -= (size_t)m;
						lws_callback_on_writable(wsi);
					} else {
						wpss->tx_len = 0;
					}
				}
			} else {
				/* 2: Root Server sending response -> Proxy Client */
				struct pss *root_pss = (struct pss *)user;

				if (root_pss && root_pss->tx_len) {
					lwsl_notice("[INSTRUMENT] LWS_CALLBACK_RAW_WRITEABLE (ROOT): Dispatching %d byte JSON response natively to Proxy UDS caller\n", (int)root_pss->tx_len);
					int m = lws_write(wsi, &root_pss->tx[LWS_PRE], root_pss->tx_len, LWS_WRITE_RAW);
					if (m < 0) return -1;
					if (m < (int)root_pss->tx_len) {
						memmove(&root_pss->tx[LWS_PRE], &root_pss->tx[LWS_PRE + m], root_pss->tx_len - (size_t)m);
						root_pss->tx_len -= (size_t)m;
						lws_callback_on_writable(wsi);
					} else {
						root_pss->tx_len = 0;
					}
				}
			}
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
		{
			uint32_t *magic = (uint32_t *)lws_get_opaque_user_data(wsi);
			if (magic && *magic == CERT_CHECK_MAGIC) {
				/* closed before we saw a certificate */
				cert_check_finish(vhd, wsi,
						  (struct cert_check_info *)magic,
						  "Connection closed");
			} else if (magic && *magic == PSS_MAGIC) {
				struct pss *wpss = (struct pss *)magic;
				wpss->cwsi = NULL;
				/*
				 * A line the root didn't finish never will be:
				 * end it, so the browser drops it, rather than
				 * the next line it gets being glued onto it
				 */
				if (wpss->rx_len ? wpss->rx[LWS_PRE + wpss->rx_len - 1] != '\n' :
						   wpss->rx_mid_line) {
					/* if rx is full, the line was lost anyway */
					if (wpss->rx_len == sizeof(wpss->rx) - LWS_PRE)
						wpss->rx_len--;
					wpss->rx[LWS_PRE + wpss->rx_len++] = '\n';
					lws_callback_on_writable(wpss->wsi);
				}
			} else if (!magic) {
				struct pss *root_pss = (struct pss *)user;

				/*
				 * Unconditional: the entry must leave
				 * vhd->clients even if root_process_active
				 * changed since RAW_ADOPT linked it
				 */
				if (root_pss) {
					/* no vhd: it detached the list as it went */
					if (vhd) {
						lws_pthread_mutex_lock(&vhd->lock);
						lws_dll2_remove(&root_pss->list);
						lws_pthread_mutex_unlock(&vhd->lock);
					}
					root_pss->rx_len = 0;
				}
			}
			lwsl_notice("%s: UDS connection closed\n", __func__);
		}
		break;

	default:
		break;
	}

	return 0;
}

static int
callback_monitor_stdwsi(struct lws *wsi, enum lws_callback_reasons reason,
                    void *user, void *in, size_t len)
{
        uint8_t buf[2048];
        int ilen;

        switch (reason) {
        case LWS_CALLBACK_RAW_CLOSE_FILE: {
		/*
		 * The spawn has to be told, or it never sees its last pipe
		 * close and never collects the child; and it must not be left
		 * pointing at this wsi once it is gone
		 */
		struct vhd *vhd = (struct vhd *)lws_get_opaque_user_data(wsi);

		if (vhd)
			lws_spawn_stdwsi_closed(vhd->lsp, wsi);
                break;
	}

        case LWS_CALLBACK_RAW_RX_FILE: {
                int _fd = (int)(intptr_t)lws_get_socket_fd(wsi);
                if (_fd < 0) return -1;
                ilen = (int)read(_fd, buf, sizeof(buf) - 1);
                if (ilen < 1) {
                        return -1;
                }
                buf[ilen] = '\0';

				char *b = (char *)buf;
				while (b && *b) {
					char *nl = (char *)strchr(b, '\n');
					if (nl) *nl++ = '\0';
					lwsl_notice("[PRIV-DAEMON] %s\n", b);
					b = nl;
				}
                return 0;
        }

        default:
                break;
        }

        return 0;
}

LWS_VISIBLE const struct lws_protocols lws_dht_dnssec_monitor_protocols[] = {
	{
		.name = "lws-dht-dnssec-stdwsi",
		.callback = callback_monitor_stdwsi,
	},
	{
		.name = "lws-dht-dnssec-monitor",
		.callback = callback_dht_dnssec_monitor,
		.per_session_data_size = sizeof(struct pss),
	},
	{
		.name = "lws-dht-dnssec-monitor-ctl",
		.callback = callback_monitor_ctl,
	},
};
LWS_VISIBLE const lws_plugin_protocol_t lws_dht_dnssec_monitor = {
	.hdr = {
		.name = "dht dnssec monitor",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC,
		.priority = 10 /* priority */
	},
	.protocols = lws_dht_dnssec_monitor_protocols,
	.count_protocols = LWS_ARRAY_SIZE(lws_dht_dnssec_monitor_protocols),
	.extensions = NULL,
	.count_extensions = 0,
};
