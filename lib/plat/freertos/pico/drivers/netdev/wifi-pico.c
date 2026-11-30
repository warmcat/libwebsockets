/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2026 Andy Green <andy@warmcat.com>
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
 *
 * The pico sdk's cyw43 (Pico W, Pico 2 W and the like) wifi netdev pieces,
 * the counterpart of wifi-esp32.c.  Nothing else should know any cyw43 apis.
 *
 * cyw43 tells nobody when the link or addresses change, it keeps them for
 * whoever asks: so instead of OS events turned into SMD ones, while it's up
 * the netdev looks at them every LWS_PICO_WIFI_POLL_US from the lws event
 * loop, and says what changed as the same SMD NETWORK events the esp32 does,
 * "linkup", "ipacq", "linkdown"... the generic netdev code and whoever else
 * follow those.
 *
 * The scan results arrive in cyw43's own context: they're kept until it says
 * the scan is done, then turned into lws netdev scan results here.
 *
 * Being an AP (alongside the station) needs a DHCP server for whoever joins,
 * which the sdk doesn't have: dhcps-pico.c is ours.
 */

#include "private-lib-core.h"
#include "private-pico-netdev.h"

#include <pico/cyw43_arch.h>
#include <lwip/netif.h>

#define LWS_PICO_WIFI_POLL_US		(250 * LWS_US_PER_MS)
/* how long associating, then getting an address by DHCP, may take */
#define LWS_PICO_WIFI_JOIN_US		(20 * LWS_US_PER_SEC)
#define LWS_PICO_WIFI_DHCP_US		(30 * LWS_US_PER_SEC)
/* cyw43 may say the AP refused us, then a good auth follows: wait and see */
#define LWS_PICO_WIFI_BADAUTH_US	(1500 * LWS_US_PER_MS)
/*
 * cyw43 often says it can't find an AP it just saw in the scan, the first few
 * times it's asked to join it: like the sdk's own connect, ask it again, until
 * LWS_PICO_WIFI_JOIN_US is up
 */
#define LWS_PICO_WIFI_REJOIN_US		(1000 * LWS_US_PER_MS)
/* the most different BSS we keep from one scan */
#define LWS_PICO_SCAN_MAX		24

#define STA				(&cyw43_state.netif[CYW43_ITF_STA])
#define AP				(&cyw43_state.netif[CYW43_ITF_AP])

/*
 * lws_netdev_instance_t:
 *   lws_netdev_instance_wifi_t:
 *     lws_netdev_instance_wifi_pico_t
 */

typedef struct lws_netdev_instance_wifi_pico {
	lws_netdev_instance_wifi_t	wnd;
	lws_sorted_usec_list_t		sul_poll;
	lws_usec_t			us_attempt;	/* we began to join */
	lws_usec_t			us_linked;	/* we were associated */
	lws_usec_t			us_badauth;	/* it refused us, 0 if not */
	lws_usec_t			us_rejoin;	/* we last asked to join */
	/* what we're joining, to ask again */
	char				j_ssid[33];
	char				j_pass[64];
	uint32_t			j_auth;
	uint8_t				j_tries;
	/* lwIP keeps a pointer to it */
	char				hostname[LWS_NETDEV_HOSTNAME_MAX + 1];
	uint8_t				scanning;
	uint8_t				attempting;	/* joining or joined */
	uint8_t				linked;		/* associated */
	uint8_t				told_ipv4;
	uint8_t				told_ipv6;
	uint8_t				saw_badauth;	/* this attempt */
} lws_netdev_instance_wifi_pico_t;

/*
 * The scan results, as cyw43 gives them to scan_cb() from its own context,
 * under its lock: one for each BSS, with its strongest rssi
 */

typedef struct {
	uint8_t				bssid[LWS_ETH_ALEN];
	char				ssid[33];
	uint8_t				ch;
	uint8_t				auth;	/* cyw43's, bit 0 WEP, 1 WPA, 2 WPA2 */
	int16_t				rssi;
} pico_scan_t;

static pico_scan_t scan_res[LWS_PICO_SCAN_MAX];
static int scan_count;

static int
pico_join(lws_netdev_instance_wifi_pico_t *wp);

static int
scan_cb(void *env, const cyw43_ev_scan_result_t *r)
{
	pico_scan_t *s;
	int n;

	(void)env;

	if (!r->ssid_len || r->ssid_len > 32)
		/* hidden ones are no use to us, we can't name them */
		return 0;

	for (n = 0; n < scan_count; n++)
		if (!memcmp(scan_res[n].bssid, r->bssid, LWS_ETH_ALEN)) {
			if (r->rssi > scan_res[n].rssi)
				scan_res[n].rssi = r->rssi;
			return 0;
		}

	if (scan_count == LWS_ARRAY_SIZE(scan_res))
		return 0;

	s = &scan_res[scan_count++];
	memcpy(s->bssid, r->bssid, LWS_ETH_ALEN);
	memcpy(s->ssid, r->ssid, r->ssid_len);
	s->ssid[r->ssid_len] = '\0';
	s->ch = (uint8_t)r->channel;
	s->auth = r->auth_mode;
	s->rssi = r->rssi;

	return 0;
}

/* cyw43 only says which of WEP, WPA and WPA2 (RSN) an AP offers */

static lws_wifi_auth_t
pico_auth(uint8_t a)
{
	if (!a)
		return LWS_WIFI_AUTH_OPEN;
	if ((a & 6) == 6)
		return LWS_WIFI_AUTH_WPA_WPA2;
	if (a & 4)
		return LWS_WIFI_AUTH_WPA2;
	if (a & 2)
		return LWS_WIFI_AUTH_WPA;

	return LWS_WIFI_AUTH_WEP;
}

static void
pico_smd(lws_netdev_instance_wifi_pico_t *wp, const char *type)
{
#if defined(LWS_WITH_SYS_SMD)
	lws_smd_msg_printf(netdev_instance_to_ctx(&wp->wnd.inst),
			   LWSSMDCL_NETWORK, "{\"type\":\"%s\",\"if\":\"%s\"}",
			   type, wp->wnd.inst.name);
#endif
}

/*
 * The scan finished: in the lws event loop, turn what cyw43 gave us into lws
 * netdev scan results, sorted by rssi, and let the generic code pick one
 */

static void
pico_scan_update(lws_netdev_instance_wifi_pico_t *wp)
{
	lws_netdev_instance_wifi_t *wnd = &wp->wnd;
	uint32_t now = lws_now_secs();
	pico_scan_t res[LWS_PICO_SCAN_MAX];
	int n, count;

	cyw43_arch_lwip_begin();
	count = scan_count;
	memcpy(res, scan_res, sizeof(res[0]) * (size_t)count);
	cyw43_arch_lwip_end();

#if defined(LWS_WITH_SYS_SMD)
	/* eg, the settings show what was seen */
	lws_smd_msg_printf(netdev_instance_to_ctx(&wnd->inst),
			   LWSSMDCL_NETWORK, "{\"type\":\"priv\",\"if\":\"%s\","
			   "\"ev\":\"scandone\",\"count\":%d}",
			   wnd->inst.name, count);
#endif

	if (wnd->state != LWSNDVWIFI_STATE_SCAN)
		return;

	for (n = 0; n < count; n++) {
		size_t m = strlen(res[n].ssid);
		lws_wifi_sta_t *w;

		w = lws_netdev_wifi_scan_find(wnd, res[n].ssid, res[n].bssid);
		if (!w) {
			w = lws_zalloc(sizeof(*w) + m + 1, __func__);
			if (!w)
				continue;

			w->ssid = (char *)&w[1];
			memcpy(w->ssid, res[n].ssid, m + 1);
			w->ssid_len = (uint8_t)m;
			memcpy(w->bssid, res[n].bssid, LWS_ETH_ALEN);
		} else
			/* we update its rssi and re-insert it */
			lws_dll2_remove(&w->list);

		if (w->rssi_count == LWS_ARRAY_SIZE(w->rssi))
			w->rssi_avg = (int16_t)(w->rssi_avg -
						w->rssi[w->rssi_next]);
		else
			w->rssi_count++;
		w->rssi[w->rssi_next] = (lws_wifi_rssi_t)res[n].rssi;
		w->rssi_avg = (int16_t)(w->rssi_avg + w->rssi[w->rssi_next++]);
		w->rssi_next = (uint8_t)(w->rssi_next &
					 (LWS_ARRAY_SIZE(w->rssi) - 1));

		lws_dll2_add_sorted(&w->list, &wnd->scan,
				    lws_netdev_wifi_rssi_sort_compare);

		w->ch = res[n].ch;
		w->authmode = (uint8_t)pico_auth(res[n].auth);
		w->last_seen = now;
	}

	lws_netdev_wifi_scan_select(wnd);
}

/* we lost the link, or failed to make it: look for one again */

static void
pico_link_lost(lws_netdev_instance_wifi_pico_t *wp, int auth_failed,
	       const char *why)
{
	struct lws_context *ctx = netdev_instance_to_ctx(&wp->wnd.inst);

	if (wp->linked)
		lws_boot_note(ctx, "%s: lost %s: %s", wp->wnd.inst.name,
			      wp->wnd.current_attempt_ssid, why);
	else
		lws_boot_note(ctx, "%s: unable to join %s: %s (asked %d "
			      "times in %dms)", wp->wnd.inst.name,
			      wp->wnd.current_attempt_ssid, why, wp->j_tries,
			      (int)((lws_now_usecs() - wp->us_attempt) /
				    LWS_US_PER_MS));

	cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA);

	/* recorded against the AP's credentials if it refused us */
	lws_netdev_wifi_link_lost(&wp->wnd, auth_failed);

	wp->attempting = 0;
	wp->linked = 0;
	wp->told_ipv4 = 0;
	wp->told_ipv6 = 0;
	wp->saw_badauth = 0;
	wp->us_badauth = 0;
	lws_explicit_bzero(wp->j_pass, sizeof(wp->j_pass));

	pico_smd(wp, "linkdown");

	wp->wnd.state = LWSNDVWIFI_STATE_SCAN;
	lws_sul_schedule(ctx, 0, &wp->wnd.sul_scan, lws_netdev_wifi_scan, 1);
}

static void
pico_tell_ipv4(lws_netdev_instance_wifi_pico_t *wp)
{
	char ip[16];
	ip4_addr_t a;

	cyw43_arch_lwip_begin();
	ip4_addr_copy(a, *netif_ip4_addr(STA));
	cyw43_arch_lwip_end();

	lws_write_numeric_address((const uint8_t *)&a, 4, ip, sizeof(ip));
	wp->told_ipv4 = 1;

#if defined(LWS_WITH_SYS_SMD)
	lws_smd_msg_printf(netdev_instance_to_ctx(&wp->wnd.inst),
			   LWSSMDCL_NETWORK, "{\"type\":\"ipacq\",\"if\":\"%s\","
			   "\"ipv4\":\"%s\"}", wp->wnd.inst.name, ip);
#endif
}

#if defined(LWS_WITH_IPV6) && LWIP_IPV6
/* SLAAC gave the station a global address */

static void
pico_check_ipv6(lws_netdev_instance_wifi_pico_t *wp)
{
	uint8_t a[16];
	char ip[48];
	int n, got = 0;

	cyw43_arch_lwip_begin();
	for (n = 0; n < LWIP_IPV6_NUM_ADDRESSES; n++)
		if (ip6_addr_ispreferred(netif_ip6_addr_state(STA, n)) &&
		    ip6_addr_isglobal(netif_ip6_addr(STA, n))) {
			memcpy(a, netif_ip6_addr(STA, n)->addr, 16);
			got = 1;
			break;
		}
	cyw43_arch_lwip_end();

	if (!got)
		return;

	lws_write_numeric_address(a, 16, ip, sizeof(ip));
	wp->told_ipv6 = 1;

#if defined(LWS_WITH_SYS_SMD)
	lws_smd_msg_printf(netdev_instance_to_ctx(&wp->wnd.inst),
			   LWSSMDCL_NETWORK, "{\"type\":\"ipacq\",\"if\":\"%s\","
			   "\"ipv6\":\"%s\"}", wp->wnd.inst.name, ip);
#endif
}
#endif

/*
 * While we're up, see what cyw43 has to say about the scan, the link and
 * our addresses, and tell everyone what changed
 */

static void
pico_poll_cb(lws_sorted_usec_list_t *sul)
{
	lws_netdev_instance_wifi_pico_t *wp = lws_container_of(sul,
				lws_netdev_instance_wifi_pico_t, sul_poll);
	struct lws_context *ctx = netdev_instance_to_ctx(&wp->wnd.inst);
	lws_usec_t now = lws_now_usecs();
	int st;

	if (wp->scanning && !cyw43_wifi_scan_active(&cyw43_state)) {
		wp->scanning = 0;
		pico_scan_update(wp);
	}

	if (!wp->attempting)
		goto again;

	cyw43_arch_lwip_begin();
	st = cyw43_tcpip_link_status(&cyw43_state, CYW43_ITF_STA);
	cyw43_arch_lwip_end();

	if (st != CYW43_LINK_BADAUTH)
		wp->us_badauth = 0;

	switch (st) {
	case CYW43_LINK_JOIN:
		/* still associating */
		if (wp->linked) {
			/* the netif went down under us */
			pico_link_lost(wp, 0, "link went down");
			break;
		}
		if (now - wp->us_attempt > LWS_PICO_WIFI_JOIN_US)
			pico_link_lost(wp, 0, "timed out associating");
		break;

	case CYW43_LINK_NOIP:
	case CYW43_LINK_UP:
		if (!wp->linked) {
			wp->linked = 1;
			wp->us_linked = now;
			lws_boot_note(ctx, "%s: joined %s, asked %d times in "
				      "%dms", wp->wnd.inst.name, wp->j_ssid,
				      wp->j_tries,
				      (int)((now - wp->us_attempt) /
					    LWS_US_PER_MS));
			pico_smd(wp, "linkup");
		}
		if (st == CYW43_LINK_UP && !wp->told_ipv4)
			pico_tell_ipv4(wp);
		if (!wp->told_ipv4 &&
		    now - wp->us_linked > LWS_PICO_WIFI_DHCP_US) {
			pico_link_lost(wp, 0, "no address by DHCP");
			break;
		}
#if defined(LWS_WITH_IPV6) && LWIP_IPV6
		if (!wp->told_ipv6)
			pico_check_ipv6(wp);
#endif
		break;

	case CYW43_LINK_BADAUTH:
		/*
		 * Usually it's final, and it deauths us soon after, but cyw43
		 * may yet see a good auth if we give it a moment
		 */
		wp->saw_badauth = 1;
		if (!wp->us_badauth)
			wp->us_badauth = now;
		else if (now - wp->us_badauth > LWS_PICO_WIFI_BADAUTH_US)
			pico_link_lost(wp, 1, "refused us, eg, wrong passphrase");
		break;
	case CYW43_LINK_NONET:
		if (now - wp->us_attempt < LWS_PICO_WIFI_JOIN_US) {
			/* usually it finds it if it's asked again */
			if (now - wp->us_rejoin > LWS_PICO_WIFI_REJOIN_US &&
			    pico_join(wp))
				pico_link_lost(wp, 0, "unable to ask again");
			break;
		}
		pico_link_lost(wp, 0, "AP not found");
		break;
	case CYW43_LINK_FAIL:
		pico_link_lost(wp, !wp->linked && wp->saw_badauth,
			       "cyw43 says the join failed");
		break;
	default: /* CYW43_LINK_DOWN */
		/* refused, then deauthed, it was the passphrase */
		pico_link_lost(wp, !wp->linked && wp->saw_badauth,
			       "disassociated");
		break;
	}

again:
	lws_sul_schedule(ctx, 0, &wp->sul_poll, pico_poll_cb,
			 LWS_PICO_WIFI_POLL_US);
}

static int
pico_join(lws_netdev_instance_wifi_pico_t *wp)
{
	wp->us_rejoin = lws_now_usecs();
	wp->j_tries++;

	/*
	 * By SSID, like the sdk's own connect: cyw43's join of a given BSSID
	 * on a given channel (its "join" iovar) mostly fails to find even an
	 * AP it just saw in the scan.  The firmware picks the best BSS of the
	 * SSID itself.
	 */
	return cyw43_wifi_join(&cyw43_state, strlen(wp->j_ssid),
			       (const uint8_t *)wp->j_ssid, strlen(wp->j_pass),
			       (const uint8_t *)wp->j_pass, wp->j_auth, NULL,
			       CYW43_CHANNEL_NONE);
}

int
lws_netdev_wifi_connect_plat(lws_netdev_instance_t *nd, const char *ssid,
			     const char *passphrase, uint8_t *bssid)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;
	uint32_t auth = CYW43_AUTH_OPEN;
	size_t pl = passphrase ? strlen(passphrase) : 0;
	int n;

	wp->wnd.inst.ops->up(&wp->wnd.inst);

	if (wp->attempting)
		cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA);

	/*
	 * cyw43 needs to be told how it authenticates: what we saw it offer
	 * in the scan, if we did.  WPA3-only APs aren't told apart from WPA2
	 * ones by cyw43's scan, they're not joined yet.
	 */

	if (pl)
		auth = CYW43_AUTH_WPA2_AES_PSK;

	cyw43_arch_lwip_begin();
	for (n = 0; bssid && n < scan_count; n++)
		if (!memcmp(scan_res[n].bssid, bssid, LWS_ETH_ALEN)) {
			if (pl && !(scan_res[n].auth & 4) &&
			    (scan_res[n].auth & 2))
				auth = CYW43_AUTH_WPA_TKIP_PSK;
			break;
		}
	cyw43_arch_lwip_end();

	lws_boot_note(netdev_instance_to_ctx(nd), "%s: joining %s", nd->name,
		      ssid);

	wp->wnd.flags |= LNDIW_MODE_STA;
	wp->attempting = 1;
	wp->linked = 0;
	wp->told_ipv4 = 0;
	wp->told_ipv6 = 0;
	wp->saw_badauth = 0;
	wp->us_badauth = 0;
	wp->us_attempt = lws_now_usecs();

	lws_strncpy(wp->j_ssid, ssid, sizeof(wp->j_ssid));
	lws_strncpy(wp->j_pass, pl ? passphrase : "", sizeof(wp->j_pass));
	wp->j_auth = auth;
	wp->j_tries = 0;

	n = pico_join(wp);
	if (n) {
		lwsl_err("%s: %s: join failed to start: %d\n", __func__,
			 nd->name, n);
		pico_link_lost(wp, 0, "unable to start joining");
		return 1;
	}

	return 0;
}

void
lws_netdev_wifi_scan_plat(lws_netdev_instance_t *nd)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;
	cyw43_wifi_scan_options_t opts;

	if (wp->scanning)
		return;

	memset(&opts, 0, sizeof(opts));

	cyw43_arch_lwip_begin();
	scan_count = 0;
	cyw43_arch_lwip_end();

	if (cyw43_wifi_scan(&cyw43_state, &opts, wp, scan_cb)) {
		lwsl_err("%s: %s scan failed\n", __func__, nd->name);
		/* the generic code tries again */
		lws_sul_schedule(netdev_instance_to_ctx(nd), 0,
				 &wp->wnd.sul_scan, lws_netdev_wifi_scan,
				 3 * LWS_US_PER_SEC);
		return;
	}

	wp->scanning = 1;
}

int
lws_netdev_wifi_event_plat(struct lws_netdev_instance *nd, lws_usec_t timestamp,
			   void *buf, size_t len)
{
	/* we told ourselves nothing privately, we poll from the event loop */

	return 0;
}

/*
 * Before we can use networking at all: cyw43 and lwIP.  With the sdk's
 * FreeRTOS cyw43 arch, it must be called from a task.
 */

int
lws_netdev_plat_init(void)
{
	if (cyw43_arch_init()) {
		lwsl_err("%s: cyw43 init failed\n", __func__);
		return 1;
	}

	return 0;
}

/* ... and before wifi: the radio on, as a station */

int
lws_netdev_plat_wifi_init(void)
{
	cyw43_arch_enable_sta_mode();
	/* like the esp32, no power saving, for latency */
	cyw43_wifi_pm(&cyw43_state, CYW43_NONE_PM);

	return 0;
}

struct lws_netdev_instance *
lws_netdev_wifi_create_plat(struct lws_context *ctx,
			    const lws_netdev_ops_t *ops,
			    const char *name, void *platinfo)
{
	lws_netdev_instance_wifi_pico_t *wp = lws_zalloc(sizeof(*wp),
							 __func__);

	if (!wp)
		return NULL;

	wp->wnd.inst.type = LWSNDTYP_WIFI;
	/* eg, for the default hostname */
	if (cyw43_wifi_get_mac(&cyw43_state, CYW43_ITF_STA, wp->wnd.inst.mac))
		lwsl_warn("%s: unable to read MAC\n", __func__);
	lws_netdev_instance_create(&wp->wnd.inst, ctx, ops, name, platinfo);

	return &wp->wnd.inst;
}

int
lws_netdev_wifi_configure_plat(struct lws_netdev_instance *nd,
			       lws_netdev_config_t *config)
{
	return 0;
}

int
lws_netdev_wifi_up_plat(struct lws_netdev_instance *nd)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;
	struct lws_context *ctx = netdev_instance_to_ctx(nd);
	char hn[LWS_NETDEV_HOSTNAME_MAX + 1];

	if (wp->wnd.flags & LNDIW_UP)
		return 0;

	/* DHCP gives it, eg, so the server can resolve it in its local DNS */
	if (lws_netdev_hostname_get(lws_netdevs_from_ctx(ctx), hn,
				    sizeof(hn)) >= 0)
		lws_netdev_wifi_hostname_plat(nd, hn);

	wp->wnd.flags |= LNDIW_UP;
	pico_smd(wp, "up");

	/* the esp32 starts with a scan when the radio starts, so do we */
	wp->wnd.state = LWSNDVWIFI_STATE_SCAN;
	lws_sul_schedule(ctx, 0, &wp->wnd.sul_scan, lws_netdev_wifi_scan, 1);
	lws_sul_schedule(ctx, 0, &wp->sul_poll, pico_poll_cb,
			 LWS_PICO_WIFI_POLL_US);

	return 0;
}

int
lws_netdev_wifi_rssi_plat(lws_netdev_instance_t *nd, int *rssi)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;
	int32_t r;

	if (!wp->linked || cyw43_wifi_get_rssi(&cyw43_state, &r))
		return 1;

	*rssi = (int)r;

	return 0;
}

/*
 * lwIP gives the netif's hostname in each DHCP request, renewals too, so a
 * change is told to the DHCP server the next time the lease is renewed
 */

int
lws_netdev_wifi_hostname_plat(lws_netdev_instance_t *nd, const char *name)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;

	lws_strncpy(wp->hostname, name, sizeof(wp->hostname));

	cyw43_arch_lwip_begin();
	netif_set_hostname(STA, wp->hostname);
	cyw43_arch_lwip_end();

	lwsl_notice("%s: %s: hostname %s\n", __func__, nd->name, name);

	return 0;
}

static void
pico_ap_stopped(lws_netdev_instance_wifi_pico_t *wp)
{
	if (!(wp->wnd.flags & LNDIW_MODE_AP))
		return;

	cyw43_arch_lwip_begin();
	lws_pico_dhcps_stop();
	cyw43_arch_lwip_end();

	cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, false,
			  cyw43_arch_get_country_code());

	cyw43_arch_lwip_begin();
	/* going, the AP's netif may have left lwIP without a default */
	netif_set_default(STA);
	cyw43_arch_lwip_end();

	wp->wnd.flags = (uint8_t)(wp->wnd.flags & ~LNDIW_MODE_AP);
	wp->wnd.ap_ipv4[0] = '\0';

	lwsl_notice("%s: %s: no longer an AP\n", __func__, wp->wnd.inst.name);
	pico_smd(wp, "apdown");
}

/*
 * Be an AP as well as a station, or stop being one.  The station goes on as
 * it was, scanning or joined.
 */

int
lws_netdev_wifi_ap_plat(lws_netdev_instance_t *nd, const char *ssid,
			const char *passphrase)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;
	size_t sl, pl = passphrase ? strlen(passphrase) : 0;
	ip4_addr_t a;
	int r;

	if (!ssid) {
		pico_ap_stopped(wp);
		return 0;
	}

	sl = strlen(ssid);
	if (!sl || sl > 32 || (pl && (pl < 8 || pl > 63)))
		return 1;

	cyw43_wifi_ap_set_ssid(&cyw43_state, sl, (const uint8_t *)ssid);
	cyw43_wifi_ap_set_password(&cyw43_state, pl,
				   (const uint8_t *)passphrase);
	cyw43_wifi_ap_set_auth(&cyw43_state, pl ? CYW43_AUTH_WPA2_AES_PSK :
						  CYW43_AUTH_OPEN);

	cyw43_wifi_set_up(&cyw43_state, CYW43_ITF_AP, true,
			  cyw43_arch_get_country_code());

	cyw43_arch_lwip_begin();
	/*
	 * cyw43 makes each netif it brings up lwIP's default: the way out is
	 * still the station's, not to whoever joined us
	 */
	netif_set_default(STA);
	ip4_addr_copy(a, *netif_ip4_addr(AP));
	r = lws_pico_dhcps_start(AP);
	cyw43_arch_lwip_end();

	if (r)
		lwsl_warn("%s: no DHCP server for our AP\n", __func__);

	wp->wnd.flags |= LNDIW_MODE_AP;
	lws_write_numeric_address((const uint8_t *)&a, 4, wp->wnd.ap_ipv4,
				  sizeof(wp->wnd.ap_ipv4));

	lwsl_notice("%s: %s: AP %s, %s, at %s\n", __func__, nd->name, ssid,
		    pl ? "WPA2" : "open", wp->wnd.ap_ipv4);

#if defined(LWS_WITH_SYS_SMD)
	lws_smd_msg_printf(netdev_instance_to_ctx(nd), LWSSMDCL_NETWORK,
			   "{\"type\":\"apup\",\"if\":\"%s\",\"ipv4\":\"%s\"}",
			   nd->name, wp->wnd.ap_ipv4);
#endif

	return 0;
}

int
lws_netdev_wifi_down_plat(struct lws_netdev_instance *nd)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)nd;

	if (!(wp->wnd.flags & LNDIW_UP))
		return 0;

	pico_smd(wp, "down");

	lws_sul_cancel(&wp->sul_poll);
	lws_sul_cancel(&wp->wnd.sul_scan);
	/* our AP, if we were one, stops with the station */
	pico_ap_stopped(wp);
	if (wp->attempting)
		cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA);
	wp->attempting = 0;
	wp->linked = 0;

	wp->wnd.flags = (uint8_t)(wp->wnd.flags & ~LNDIW_UP);

	return 0;
}

void
lws_netdev_wifi_destroy_plat(struct lws_netdev_instance **pnd)
{
	lws_netdev_instance_wifi_pico_t *wp =
				(lws_netdev_instance_wifi_pico_t *)*pnd;

	if (!wp)
		return;

	lws_netdev_wifi_down_plat(*pnd);
	lws_sul_cancel(&wp->sul_poll);
	lws_sul_cancel(&wp->wnd.sul_scan);
	lws_netdev_wifi_scan_empty(&wp->wnd);
	lws_explicit_bzero(wp->j_pass, sizeof(wp->j_pass));
	lws_netdev_instance_remove_destroy(*pnd);
	*pnd = NULL;
}
