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
 * Shared between the monitor's translation units.  Include
 * <libwebsockets.h> (with the plugin DLL dance) before this.
 */

#if !defined(__LWS_DHT_DNSSEC_MONITOR_PRIVATE_H__)
#define __LWS_DHT_DNSSEC_MONITOR_PRIVATE_H__

#include <sys/types.h>

#define PSS_MAGIC 0x50535301
#define MONITOR_IPC_BUF_SIZE 65536

/*
 * Smallest amount of room in the shared IPC tx buffer worth starting a new
 * response into: comfortably larger than any fixed response envelope in this
 * plugin, so a response either fits or is not begun at all
 */
#define MONITOR_TX_MIN_ROOM 1024

/* room for the proxy's own lines to the browser, eg, a round of DHT serials */
#define MONITOR_UI_TX_SIZE 16384

struct pss {
	uint32_t magic;
	struct lws *wsi;
	struct lws *cwsi;

	lws_sorted_usec_list_t sul;
	int retry_count;

	/* TX (proxy -> root) buffer */
	uint8_t tx[LWS_PRE + MONITOR_IPC_BUF_SIZE];
	size_t tx_len;

	/*
	 * RX buffer: on the proxy side it holds the root's responses waiting
	 * to go out on the browser ws; on the root side it is the line
	 * reassembly buffer for this one UDS client's requests.  It has to be
	 * per-connection either way, since UDS clients do not trust each
	 * other and a request can span several reads
	 */
	uint8_t rx[LWS_PRE + MONITOR_IPC_BUF_SIZE];
	size_t rx_len;

	lws_dll2_t list;

	/*
	 * Proxy: lines the proxy itself has for the browser, see
	 * monitor_ui_push().  They can only go between the root's lines, so
	 * they wait while what went out from rx ended partway through one
	 */
	uint8_t ui_tx[LWS_PRE + MONITOR_UI_TX_SIZE];
	size_t ui_tx_len;
	char rx_mid_line;

	/*
	 * Proxy: the domain whose propagation over the DHT this browser is
	 * watching, see monitor-serials.c
	 */
	struct vhd *vhd;
	lws_sorted_usec_list_t sul_serials;
	char serials_domain[128];
	lws_usec_t serials_fast_until;	/* poll quickly until then */
	lws_usec_t serials_last;	/* when the last round started */
	time_t serials_signed_mtime;	/* of the signed zone we last read */
	uint32_t serials_signed;	/* its serial */
	char serials_signed_known;	/* the browser was told it */
	char serials_refused;		/* the browser was told */
};

struct pub_state {
	struct lws_dll2 list;
	char domain[64];
	time_t mtime;
};

/* one address range -> country row from the downloaded CSV cache */

struct inv_grange4 {
	uint32_t		start;
	uint32_t		end;
	char			cc[3];
};

struct inv_grange6 {
	unsigned char		start[16];
	unsigned char		end[16];
	char			cc[3];
};

/*
 * IP -> country caches lazily parsed from the dbip-country CSVs kept in
 * <base-dir>/geo, plus any in-flight re-download of them
 */
struct inv_geo {
	struct inv_grange4	*r4;
	size_t			n4;
	time_t			mt4;
	struct inv_grange6	*r6;
	size_t			n6;
	time_t			mt6;
	void			*dl4;
	void			*dl6;
};

struct vhd {
	struct lws_context *context;
	struct lws_vhost *vhost;
	const struct lws_dht_dnssec_ops *ops;

	char *base_dir;
	const char *uds_path;
	uint32_t signature_duration;

	lws_sorted_usec_list_t sul_timer;
	lws_sorted_usec_list_t sul_fast_timer;
	struct lws_dir_notify *dn;

	/*
	 * With LWS_MAX_SMP > 1, the browsers' ws connections on the proxy, and
	 * the proxies' UDS connections on the root process, are on any
	 * service thread, while SMD delivery, the root process' spawn and
	 * reap, and the vhd's timers are on the first, tsi 0.  So the lists
	 * of them, and what threads other than tsi 0 read of what it writes,
	 * are under lock, and a connection is only queued on by its own
	 * thread: others hand the line to it with lws_wsi_handoff().
	 *
	 * The timers run holding their pt lock, so this lock is taken after
	 * that, and nothing that takes a pt lock, eg, cancelling a sul or
	 * closing a wsi, is done holding it.
	 */
	lws_pthread_mutex(lock)

	struct lws_spawn_piped *lsp;
	int root_process_active; /* lock */

	char cookie_name[64];
	/* "origin-allow" pvo: further origins the UI ws accepts, or NULL */
	const char *origin_allow;
	char jwk_path[256];
	struct lws_jwk jwk;

	char auth_token[129];
	struct lws_jwk auth_jwk;

	lws_dll2_owner_t ui_clients; /* lock */
	struct lws_smd_peer *smd_peer;
	char ext_ips[256]; /* written on tsi 0 under lock */

	/* ACME client configuration state */
	int acme_production;
	char acme_email[128];
	char acme_profile[128];

	uid_t proxy_uid;
	gid_t proxy_gid;

	/* UDS Proxy clients queue */
	lws_dll2_owner_t clients; /* lock */

	lws_dll2_owner_t pub_states;
	int initial_parent_scan_done;

	/* server IP inventory geolocation state (root process) */
	lws_sorted_usec_list_t sul_geo;
	struct inv_geo		geo;

	/*
	 * Root process: the DHT-detected external addresses, as forwarded
	 * by the proxy over our stdin, see monitor-extip.c.  extip_gen
	 * counts changes; extip_gen_scanned is the generation every
	 * dynamic zone was last checked against
	 */
	char			extip4[64];
	char			extip6[64];
	lws_usec_t		extip_since;	/* first address known */
	unsigned int		extip_gen;
	unsigned int		extip_gen_scanned;
	int			extip_retry;

	char			ctl_rx[512];
	size_t			ctl_rx_len;
	char			ctl_rx_discard;
	char			ctl_rx_token_done; /* first line consumed */

	/*
	 * Proxy process: registry whois refresh, see monitor-whois.c
	 */
	lws_sorted_usec_list_t	sul_whois;
	struct lws_async_ipc	*whois_ipc;
	struct mon_whois_q	*whois_q;	/* query in flight, or NULL */
	lws_dll2_owner_t	whois_tried;	/* struct mon_whois_tried */
	char			whois_ipc_rx[256]; /* root's answer lines */
	size_t			whois_ipc_rx_len;
	unsigned int		whois_refusals;
	/*
	 * NULL / 0 to find each domain's registry from IANA, as normal: set
	 * by api-test-dnssec-monitor-whois to its local fake registry
	 */
	const char		*whois_server;
	uint16_t		whois_port;
};

struct monitor_req_args {
	char req[32];
	char domain[128];
	char subdomain[128];
	char email[128];
	char organization[128];
	char directory_url[256];
	char *zone_buf;
	int zone_len;
	int zone_alloc;
	char jwt[2048];
	char suffix[64];
	int port;
	int enabled;
	int production;
	char country[128];
	char state[128];
	char locality[128];
	char profile[128];
	char key_type[32];
	int sign_validity_days;
	int cursor;

	/*
	 * Currently DHT-detected external addresses, as IPv4 / IPv6 literal
	 * hints from the UI.  They resolve ${EXTIP4} / ${EXTIP6} records in
	 * zonefiles to real addresses for the inventory; empty strings when
	 * the client does not know them yet
	 */
	char ip4[64];
	char ip6[64];
};

typedef void (*monitor_req_handler_t)(struct vhd *vhd, struct pss *root_pss,
				      struct monitor_req_args *a);

/*
 * Any string interpolated into composed JSON, whether it came from an IPC
 * request or was read off storage, must be escaped first: lws_json_purify()
 * produces the \t / \n / \r / \\ / \uXXXX forms so quotes and control chars
 * cannot break out of the string and inject arbitrary JSON members.
 *
 * esc must be sized for 6x expansion of the worst-case input plus the NUL.
 */
static inline const char *
json_escape(char *esc, size_t esc_len, const char *s)
{
	return lws_json_purify(esc, s, (int)esc_len, NULL);
}

/*
 * Buffer sizes for escaping each kind of interpolated string: the largest
 * expansion lws_json_purify() can apply is 6x, plus the NUL.
 */
#define MON_ESC_DOMAIN_SZ	(6 * 256 + 8)
#define MON_ESC_FIELD_SZ	(6 * 128 + 8)

/*
 * How long the zones we sign are valid for, see monitor_sign_validity_load().
 * Every version of a zone we ever signed verifies until its RRSIGs expire, and
 * a DHT node that never held the zone may take any of them (G-532), so the
 * default is short, LWS_AUTH_DNS_SIGN_VALIDITY_DEFAULT_SECS (6 days), and a
 * zone is re-signed when half of it has passed.  The expiry scan runs every 4
 * hours, so a day is the least that leaves it time to.
 */
#define MON_SIGN_VALIDITY_DEFAULT_DAYS	(LWS_AUTH_DNS_SIGN_VALIDITY_DEFAULT_SECS / \
					 (24 * 3600))
#define MON_SIGN_VALIDITY_MIN_SECS	(24 * 3600)
#define MON_SIGN_VALIDITY_MAX_DAYS	365

/* monitor-csr.c */

/*
 * The most a CSR from the client that holds a cert's key may be, as the
 * base64url of its DER: what the ACME client can carry to the CA, its
 * ACME_CSR_B64_MAX
 */
#define MON_CSR_B64_MAX		2048

/*
 * A cert whose private key its client holds: where what is kept about it is.
 * domain and fqdn must already be known to be DNS names, the request handling
 * refuses anything else.
 */
struct monitor_csr {
	const char	*base_dir;
	const char	*env;		/* "production" or "staging" */
	const char	*domain;
	const char	*fqdn;
};

/* nonzero if the len chars at csr can be a CSR as base64url */
int
monitor_csr_valid(const char *csr, size_t len);

/*
 * The path of the cert's file of that kind, "csr", "issued" or "renew".
 * Returns nonzero if it doesn't fit.
 */
int
monitor_csr_path(const struct monitor_csr *c, const char *kind, char *path,
		 size_t len);

/*
 * The CSR filed at path, into buf, which has room for MON_CSR_B64_MAX + 1.
 * Returns its length, 0 if there is none, or -1 if what is there can't be
 * read or isn't one: the stub that files them is the only other writer, but
 * what we hand on goes to the CA.  buf is a NUL-terminated string however it
 * returns, empty unless it returns a length.
 */
int
monitor_csr_read(const char *path, char *buf);

/* whether a CSR is waiting to be issued, and whether a reissue is wanted */
void
monitor_csr_state(const struct monitor_csr *c, int *waiting, int *renew);

#define MON_CSR_ISSUED		0
#define MON_CSR_SUPERSEDED	1

/*
 * The cert for the CSR given was stored.  If it is the one waiting, it
 * becomes the one the cert was issued for, and a reissue that was wanted is
 * over: MON_CSR_ISSUED.  If another is waiting by now, nothing changes:
 * MON_CSR_SUPERSEDED.  Otherwise -1, with errno set.
 */
int
monitor_csr_issued(const struct monitor_csr *c, const char *csr, size_t len);

/*
 * Note that the cert is to be reissued, for its client to be told.  The csr
 * dir must be there.  Returns 0, or -1 with errno set.
 */
int
monitor_csr_renew(const struct monitor_csr *c);

/* monitor-ipc-auth.c */

/*
 * Who, in the unprivileged process, signed an IPC request: its JWT's "sub"
 */
#define MON_IPC_SUB_UI		"ui"		/* the proxy, for a browser */
#define MON_IPC_SUB_ACME	"acme-client"
#define MON_IPC_SUB_WHOIS	"whois"

typedef enum {
	MON_IPC_AUTH_OK,
	MON_IPC_AUTH_FAILED,		/* no, bad or expired JWT */
	MON_IPC_AUTH_NOT_PERMITTED,	/* valid, but not for this request */
} mon_ipc_auth_t;

/*
 * Check the JWT of an IPC request to the root process for request req.  The
 * secret is a LWS_GENCRYPTO_KTY_OCT auth_jwk; anything else fails.
 */
mon_ipc_auth_t
monitor_ipc_authorize(struct lws_context *cx, struct lws_jwk *auth_jwk,
		      const char *jwt, const char *req);

/* monitor-extip.c */

#define MON_AUTH_KEY_LEN	64

/* install the UDS IPC HS256 key, and its hex form for the stub blob */
int
monitor_auth_key_set(struct vhd *vhd, const uint8_t *key);

#define MON_EXTIP_USES_4	1
#define MON_EXTIP_USES_6	2

/*
 * How long after the first external address is known a zone still waits
 * for the other family, if it was never signed with one, before signing it
 * without
 */
#define MON_EXTIP_SETTLE_US	(60 * LWS_US_PER_SEC)

/* the stored IPv6 suffix, or empty */
void
monitor_extip_suffix(struct vhd *vhd, char *out, size_t outlen);
/* canonical ip6 with its low 16 bits replaced by a 1..4 hex digit suffix */
int
monitor_extip_apply_suffix(char *out, size_t outlen, const char *ip6,
			   const char *suffix);
/* MON_EXTIP_USES_* bits of the macros the zonefile uses, or -1 */
int
monitor_extip_zone_uses(const char *zone_path);
/*
 * the macro values for a zone using \p uses: the live address, else the one
 * \p state_path (if not NULL) says it was last signed with, else empty
 */
void
monitor_extip_for_zone(struct vhd *vhd, int uses, const char *state_path,
		       char *ip4, size_t ip4_len, char *ip6, size_t ip6_len);
int
monitor_extip_signed_matches(const char *state_path, const char *ip4,
			     const char *ip6);
int
monitor_extip_record(const char *state_path, const char *ip4, const char *ip6);
int
monitor_extip_ctl_line(struct vhd *vhd, const char *line, size_t len);
void
monitor_extip_ctl_rx(struct vhd *vhd, const char *in, size_t len);
int
callback_monitor_ctl(struct lws *wsi, enum lws_callback_reasons reason,
		     void *user, void *in, size_t len);

/* monitor-inventory.c */

void
handle_req_get_ip_inventory(struct vhd *vhd, struct pss *root_pss,
			     struct monitor_req_args *a);

int
monitor_whois_start(struct vhd *vhd);
void
monitor_whois_stop(struct vhd *vhd);
void
monitor_whois_timer_cb(lws_sorted_usec_list_t *sul);

/* monitor-geo.c */

/*
 * Country-level IP geolocation for the inventory map: addresses whose
 * names carry no LOC record are placed at their country's centroid,
 * using CSVs downloaded monthly from sapics/ip-location-db (DBIP
 * country lite) into <base-dir>/geo
 */
const char *
inv_geo_cc(struct vhd *vhd, const char *ip, int is_v6);
int
inv_geo_centroid(const char *cc, double *lat, double *lon);
int
inv_geo_loc_parse(const char *rdata, double *lat, double *lon);
void
inv_geo_timer_cb(lws_sorted_usec_list_t *sul);
void
inv_geo_destroy(struct vhd *vhd);

/* download state machine driven from the main callback by magic */

#define INV_GEO_DL_MAGIC 0x6E6B6701

struct inv_geo_dl {
	uint32_t	magic;
	struct vhd	*vhd;
	int		is_v6;
	int		fd;
	size_t		got;
	char		final[1024];
	char		tmp[1064];
	/* a CONNECTION_ERROR can arrive while we are still inside
	 * lws_client_connect_via_info(): the download is left for
	 * inv_geo_dl_create() to destroy then */
	char		in_connect;
	char		failed_early;
};

struct inv_geo_dl *
inv_geo_dl_create(struct vhd *vhd, int is_v6);
int
inv_geo_dl_rx(struct inv_geo_dl *g, const char *in, size_t len);
void
inv_geo_dl_complete(struct inv_geo_dl *g);
void
inv_geo_dl_fail(struct inv_geo_dl *g);

/* monitor-acme.c */

/*
 * If the browser's request is one the proxy answers itself, answer it into
 * reply and return the length of the whole line put there (0 if it didn't
 * fit).  -1 means it is for the root process.
 */
int
monitor_ui_local_req(struct lws_context *cx, const void *in, size_t len,
		     char *reply, size_t reply_len);

/*
 * If the LWSSMDCL_CERTS message is the ACME client's answer to a forced
 * reissue, put it in line as a whole line for the browsers and return its
 * length, else return -1
 */
int
monitor_acme_result_ui_line(const void *in, size_t len, char *line,
			    size_t line_len);

/* monitor-serials.c */

/*
 * Queue one whole line for the browser, from the proxy itself.  Returns
 * nonzero if there was no room for it, and then nothing was queued.
 */
int
monitor_ui_push(struct pss *pss, const char *format, ...) LWS_FORMAT(2);

/* a line to every browser, from any thread */
void
monitor_ui_broadcast(struct vhd *vhd, const char *line, size_t len);

/*
 * If the browser's request is about watching a domain's serials across the
 * DHT, act on it and return 0, else return -1: it is not ours
 */
int
monitor_serials_ui_req(struct pss *pss, const void *in, size_t len);

/* stop watching, eg, as the browser goes */
void
monitor_serials_stop(struct pss *pss);

#endif
