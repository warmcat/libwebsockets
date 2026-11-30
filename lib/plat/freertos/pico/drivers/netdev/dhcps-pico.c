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
 * A small DHCPv4 server for our AP, when the pico is one: esp-netif has one of
 * its own, the pico sdk's cyw43 + lwIP has none.  It gives whoever joins one
 * of a few addresses on the AP's subnet, with us as their router and DNS
 * server, so the captive DNS can answer them.
 *
 * It's lwIP's raw udp api, so it runs in lwIP's tcpip thread, not lws': it
 * shares nothing with lws but its start and stop.
 */

#include "private-lib-core.h"
#include "private-pico-netdev.h"

#include <lwip/udp.h>
#include <lwip/pbuf.h>
#include <lwip/netif.h>
#include <lwip/sys.h>

#define DHCPS_PORT		67
#define DHCPC_PORT		68

/* the addresses we give out are .16 to .16 + DHCPS_LEASES - 1 on the subnet */
#define DHCPS_FIRST_HOST	16
#define DHCPS_LEASES		8
#define DHCPS_LEASE_SECS	(2 * 3600)

#define DHCP_BOOTREQUEST	1
#define DHCP_BOOTREPLY		2

#define DHCP_DISCOVER		1
#define DHCP_OFFER		2
#define DHCP_REQUEST		3
#define DHCP_DECLINE		4
#define DHCP_ACK		5
#define DHCP_NAK		6
#define DHCP_RELEASE		7

#define OPT_PAD			0
#define OPT_SUBNET_MASK		1
#define OPT_ROUTER		3
#define OPT_DNS			6
#define OPT_REQ_IP		50
#define OPT_LEASE_TIME		51
#define OPT_MSG_TYPE		53
#define OPT_SERVER_ID		54
#define OPT_END			255

/* the fixed part of a DHCP message, up to and including the magic cookie */
#define DHCP_OFS_OP		0
#define DHCP_OFS_XID		4
#define DHCP_OFS_FLAGS		10
#define DHCP_OFS_CIADDR		12
#define DHCP_OFS_YIADDR		16
#define DHCP_OFS_SIADDR		20
#define DHCP_OFS_CHADDR		28
#define DHCP_OFS_MAGIC		236
#define DHCP_OFS_OPTIONS	240
/* the most a client must accept, without its options' overload */
#define DHCP_MSG_MAX		548

typedef struct {
	uint8_t			mac[6];
	uint32_t		expiry_ms; /* sys_now(), 0 = free */
} dhcps_lease_t;

static struct {
	struct udp_pcb		*pcb;
	struct netif		*netif;
	ip4_addr_t		us;
	ip4_addr_t		mask;
	dhcps_lease_t		lease[DHCPS_LEASES];
	uint8_t			rx[DHCP_MSG_MAX];
} dhcps;

static const uint8_t magic[] = { 99, 130, 83, 99 };

static const uint8_t *
opt_find(const uint8_t *o, size_t len, uint8_t code, uint8_t *olen)
{
	size_t n = 0;

	while (n < len) {
		if (o[n] == OPT_PAD) {
			n++;
			continue;
		}
		if (o[n] == OPT_END || n + 2 > len)
			break;
		if (n + 2 + o[n + 1] > len)
			break;
		if (o[n] == code) {
			*olen = o[n + 1];
			return &o[n + 2];
		}
		n += 2u + o[n + 1];
	}

	return NULL;
}

static uint32_t
lease_addr(int idx)
{
	return (ip4_addr_get_u32(&dhcps.us) & ip4_addr_get_u32(&dhcps.mask)) |
		lwip_htonl((uint32_t)(DHCPS_FIRST_HOST + idx));
}

static int
lease_idx_of_addr(uint32_t a)
{
	int n;

	for (n = 0; n < DHCPS_LEASES; n++)
		if (lease_addr(n) == a)
			return n;

	return -1;
}

static int
lease_live(int idx, uint32_t now)
{
	return dhcps.lease[idx].expiry_ms &&
	       (int32_t)(dhcps.lease[idx].expiry_ms - now) > 0;
}

/* the lease the client has, or a free one for it, or -1 */

static int
lease_for(const uint8_t *mac, uint32_t now)
{
	int n, free_idx = -1;

	for (n = 0; n < DHCPS_LEASES; n++) {
		if (!memcmp(dhcps.lease[n].mac, mac, 6) &&
		    dhcps.lease[n].expiry_ms)
			return n;
		if (free_idx < 0 && !lease_live(n, now))
			free_idx = n;
	}

	return free_idx;
}

static uint8_t *
opt_put(uint8_t *p, uint8_t code, const void *v, uint8_t len)
{
	*p++ = code;
	*p++ = len;
	memcpy(p, v, len);

	return p + len;
}

static void
dhcps_reply(const uint8_t *req, uint8_t type, uint32_t yiaddr)
{
	uint32_t lt = lwip_htonl(DHCPS_LEASE_SECS), us, mask;
	struct pbuf *pb;
	uint8_t *r, *p;

	pb = pbuf_alloc(PBUF_TRANSPORT, DHCP_MSG_MAX, PBUF_RAM);
	if (!pb)
		return;

	r = (uint8_t *)pb->payload;
	memset(r, 0, DHCP_MSG_MAX);

	r[DHCP_OFS_OP]	= DHCP_BOOTREPLY;
	r[1]		= 1;	/* htype ethernet */
	r[2]		= 6;	/* hlen */
	memcpy(&r[DHCP_OFS_XID], &req[DHCP_OFS_XID], 4);
	memcpy(&r[DHCP_OFS_FLAGS], &req[DHCP_OFS_FLAGS], 2);
	memcpy(&r[DHCP_OFS_YIADDR], &yiaddr, 4);
	us = ip4_addr_get_u32(&dhcps.us);
	memcpy(&r[DHCP_OFS_SIADDR], &us, 4);
	memcpy(&r[DHCP_OFS_CHADDR], &req[DHCP_OFS_CHADDR], 16);
	memcpy(&r[DHCP_OFS_MAGIC], magic, sizeof(magic));

	p = &r[DHCP_OFS_OPTIONS];
	p = opt_put(p, OPT_MSG_TYPE, &type, 1);
	p = opt_put(p, OPT_SERVER_ID, &us, 4);
	if (type != DHCP_NAK) {
		mask = ip4_addr_get_u32(&dhcps.mask);
		p = opt_put(p, OPT_LEASE_TIME, &lt, 4);
		p = opt_put(p, OPT_SUBNET_MASK, &mask, 4);
		/* we're their way out, and their DNS: see captive DNS */
		p = opt_put(p, OPT_ROUTER, &us, 4);
		p = opt_put(p, OPT_DNS, &us, 4);
	}
	*p++ = OPT_END;

	pbuf_realloc(pb, (u16_t)lws_ptr_diff(p, r));

	/* they have no address yet, so it's broadcast on our AP */
	udp_sendto_if(dhcps.pcb, pb, IP_ADDR_BROADCAST, DHCPC_PORT,
		      dhcps.netif);
	pbuf_free(pb);
}

static void
dhcps_rx(void *arg, struct udp_pcb *pcb, struct pbuf *pb, const ip_addr_t *addr,
	 u16_t port)
{
	uint32_t now = sys_now(), want = 0;
	const uint8_t *o, *mac;
	uint8_t ol = 0, type;
	size_t len, olen;
	int idx;

	(void)arg;
	(void)pcb;
	(void)addr;
	(void)port;

	len = pbuf_copy_partial(pb, dhcps.rx, sizeof(dhcps.rx), 0);
	pbuf_free(pb);

	if (len < DHCP_OFS_OPTIONS + 3 ||
	    dhcps.rx[DHCP_OFS_OP] != DHCP_BOOTREQUEST ||
	    dhcps.rx[1] != 1 || dhcps.rx[2] != 6 ||
	    memcmp(&dhcps.rx[DHCP_OFS_MAGIC], magic, sizeof(magic)))
		return;

	mac = &dhcps.rx[DHCP_OFS_CHADDR];
	olen = len - DHCP_OFS_OPTIONS;

	o = opt_find(&dhcps.rx[DHCP_OFS_OPTIONS], olen, OPT_MSG_TYPE, &ol);
	if (!o || ol != 1)
		return;
	type = *o;

	switch (type) {
	case DHCP_DISCOVER:
		idx = lease_for(mac, now);
		if (idx < 0) {
			lwsl_warn("%s: no free addresses\n", __func__);
			return;
		}
		/* held for them briefly, until they ask for it */
		memcpy(dhcps.lease[idx].mac, mac, 6);
		if (!lease_live(idx, now))
			dhcps.lease[idx].expiry_ms = (now + 30000) | 1;
		dhcps_reply(dhcps.rx, DHCP_OFFER, lease_addr(idx));
		return;

	case DHCP_REQUEST:
		o = opt_find(&dhcps.rx[DHCP_OFS_OPTIONS], olen, OPT_SERVER_ID,
			     &ol);
		if (o && (ol != 4 || memcmp(o, &dhcps.us, 4)))
			/* they took someone else's offer */
			return;

		o = opt_find(&dhcps.rx[DHCP_OFS_OPTIONS], olen, OPT_REQ_IP,
			     &ol);
		if (o && ol == 4)
			memcpy(&want, o, 4);
		else
			/* renewing what they have */
			memcpy(&want, &dhcps.rx[DHCP_OFS_CIADDR], 4);

		idx = lease_idx_of_addr(want);
		if (idx < 0 || (lease_live(idx, now) &&
				memcmp(dhcps.lease[idx].mac, mac, 6))) {
			dhcps_reply(dhcps.rx, DHCP_NAK, 0);
			return;
		}

		memcpy(dhcps.lease[idx].mac, mac, 6);
		dhcps.lease[idx].expiry_ms =
				(now + DHCPS_LEASE_SECS * 1000u) | 1;
		dhcps_reply(dhcps.rx, DHCP_ACK, want);
		return;

	case DHCP_DECLINE:
	case DHCP_RELEASE:
		idx = lease_for(mac, now);
		if (idx >= 0 && !memcmp(dhcps.lease[idx].mac, mac, 6)) {
			if (type == DHCP_RELEASE)
				dhcps.lease[idx].expiry_ms = 0;
			else
				/* someone else has it: keep it unused a while */
				memset(dhcps.lease[idx].mac, 0, 6);
		}
		return;

	default:
		return;
	}
}

/* call with the lwIP core locked */

int
lws_pico_dhcps_start(struct netif *netif)
{
	if (dhcps.pcb)
		return 0;

	memset(&dhcps.lease, 0, sizeof(dhcps.lease));
	dhcps.netif = netif;
	ip4_addr_copy(dhcps.us, *netif_ip4_addr(netif));
	ip4_addr_copy(dhcps.mask, *netif_ip4_netmask(netif));

	dhcps.pcb = udp_new();
	if (!dhcps.pcb)
		return 1;

	ip_set_option(dhcps.pcb, SOF_BROADCAST);
	udp_bind_netif(dhcps.pcb, netif);
	if (udp_bind(dhcps.pcb, IP4_ADDR_ANY, DHCPS_PORT) != ERR_OK) {
		udp_remove(dhcps.pcb);
		dhcps.pcb = NULL;
		return 1;
	}
	udp_recv(dhcps.pcb, dhcps_rx, NULL);

	return 0;
}

void
lws_pico_dhcps_stop(void)
{
	if (!dhcps.pcb)
		return;

	udp_remove(dhcps.pcb);
	dhcps.pcb = NULL;
	dhcps.netif = NULL;
}
