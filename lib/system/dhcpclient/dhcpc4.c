 /*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2021 Andy Green <andy@warmcat.com>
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
 * The protocol part of dhcp4 client
 */

#include "private-lib-core.h"
#include "private-lib-system-dhcpclient.h"

#define LDHC_OP_BOOTREQUEST 1
#define LDHC_OP_BOOTREPLY 2

/* IPv4 header without options, + UDP header... see rawdisc4[] below */
#define LWS_DHCPC4_UHLEN	28
/* offset in the BOOTP message of the RFC2132 magic cookie */
#define LWS_DHCPC4_COOKIE_OFS	0xec

/*
 *  IPv4... max total 576
 *
 * 0                   1                   2                   3
 * 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |     op (1)    |   htype (1)   |   hlen (1)    |   hops (1)    |
 * +---------------+---------------+---------------+---------------+
 * |  +04                       xid (4)                            |
 * +-------------------------------+-------------------------------+
 * |  +08      secs (2)            |  +0a         flags (2)        |
 * +-------------------------------+-------------------------------+
 * |  +0C                     ciaddr  (4)      client IP           |
 * +---------------------------------------------------------------+
 * |  +10                     yiaddr  (4)      your IP             |
 * +---------------------------------------------------------------+
 * |  +14                     siaddr  (4)      server IP           |
 * +---------------------------------------------------------------+
 * |  +18                     giaddr  (4)      gateway IP          |
 * +---------------------------------------------------------------+
 * |                                                               |
 * |  +1C                     chaddr  (16)     client HWADDR       |
 * +---------------------------------------------------------------+
 * |                                                               |
 * |  +2C                     sname   (64)                         |
 * +---------------------------------------------------------------+
 * |                                                               |
 * |  +6C                     file    (128)                        |
 * +---------------------------------------------------------------+
 * |                                                               |
 * |  +EC                     options (variable)                   |
 * +---------------------------------------------------------------+
 */

static const uint8_t rawdisc4[] = {
	0x45, 0x00, 0, 0, 0, 0, 0x40, 0, 0x2e, IPPROTO_UDP,
	0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
	0, 68, 0, 67, 0, 0, 0, 0
};

static const uint32_t botable2[] = { 1500, 1750, 5000 /* in case dog slow */ };
static const lws_retry_bo_t bo2 = {
	botable2, LWS_ARRAY_SIZE(botable2), LWS_RETRY_CONCEAL_ALWAYS, 0, 0, 20 };

static int
lws_dhcpc4_prep(uint8_t *start, unsigned int bufsiz, lws_dhcpc_req_t *r, int op)
{
	uint8_t *p = start;

	memset(start, 0, bufsiz);

	*p++ = 1;
	*p++ = 1;
	*p++ = 6; /* sizeof ethernet MAC */

	memcpy(p + 1, r->xid, 4);

//	p[7] = 0x80; /* broadcast flag */

	p += 0x1c - 3;

	if (lws_plat_ifname_to_hwaddr(r->wsi_raw->io->desc.sockfd,
				      (const char *)&r[1], r->is.mac, 6) < 0)
		return -1;

	memcpy(p, r->is.mac, 6);

	p += 16 + 64 + 128;

	*p++ = 0x63; /* RFC2132 Magic Cookie indicates start of options */
	*p++ = 0x82;
	*p++ = 0x53;
	*p++ = 0x63;

	*p++ = LWSDHC4POPT_MESSAGE_TYPE;
	*p++ = 1;	/* length */
	*p++ = (uint8_t)op;

	switch (op) {
	case LWSDHC4PDISCOVER:
		*p++ = LWSDHC4POPT_PARAM_REQ_LIST;
		*p++ = 4; 	/* length */
		*p++ = LWSDHC4POPT_SUBNET_MASK;
		*p++ = LWSDHC4POPT_ROUTER;
		*p++ = LWSDHC4POPT_DNSERVER;
		*p++ = LWSDHC4POPT_DOMAIN_NAME;
		break;

	case LWSDHC4PREQUEST:
		if (r->is.sa46[LWSDH_SA46_IP].sa4.sin_family != AF_INET)
			break;
		*p++ = LWSDHC4POPT_REQUESTED_ADS;
		*p++ = 4; 	/* length */
		lws_ser_wu32be(p, r->is.sa46[LWSDH_SA46_IP].sa4.sin_addr.s_addr);
		p += 4;
		*p++ = LWSDHC4POPT_SERVER_ID;
		*p++ = 4; 	/* length */
		lws_ser_wu32be(p, r->is.sa46[LWSDH_SA46_DHCP_SERVER].sa4.sin_addr.s_addr);
		p += 4;
		break;
	}

	*p++ = LWSDHC4POPT_END_OPTIONS;

	return lws_ptr_diff(p, start);
}

/*
 * Is the interface already configured the way this lease wants it?  That is
 * what lws_plat_ifconfig() applies: the address, its mask and the router.
 */

static int
lws_dhcpc4_applied(const lws_dhcpc_req_t *r)
{
	return r->applied &&
	       !lws_sa46_compare_ads(&r->held.sa46[LWSDH_SA46_IP],
				     &r->is.sa46[LWSDH_SA46_IP]) &&
	       !lws_sa46_compare_ads(&r->held.sa46[LWSDH_SA46_IPV4_ROUTER],
				     &r->is.sa46[LWSDH_SA46_IPV4_ROUTER]) &&
	       r->held.nums[LWSDH_IPV4_SUBNET_MASK] ==
				     r->is.nums[LWSDH_IPV4_SUBNET_MASK];
}

static int
callback_dhcpc4(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	       void *in, size_t len)
{
	lws_dhcpc_req_t *r = (lws_dhcpc_req_t *)user;
	uint8_t pkt[LWS_PRE + 576], *p = pkt + LWS_PRE;
	int n, m;

	switch (reason) {

        case LWS_CALLBACK_RAW_ADOPT:
		lwsl_debug("%s: LWS_CALLBACK_RAW_ADOPT\n", __func__);
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: udp conn failed\n", __func__);

		/* fallthru */
	case LWS_CALLBACK_RAW_CLOSE:
		lwsl_debug("%s: LWS_CALLBACK_RAW_CLOSE\n", __func__);
		if (!r)
			break;
		r->wsi_raw = NULL;
		lws_sul_cancel(&r->sul_write);
		if (r->state != LDHC_BOUND) {
			r->state = LDHC_INIT;
			lws_retry_sul_schedule(r->context, 0, &r->sul_conn,
					       &bo2, lws_dhcpc4_retry_conn,
					       &r->retry_count_conn);
		}
		break;

	case LWS_CALLBACK_RAW_RX:

		if (!r)
			break;

		if (lws_dhcpc4_parse(r, in, len))
			break;

		/*
		 * that's it... commit to the configuration
		 */

		/*
		 * Set up our network interface as offered... unless that is
		 * how we left it, as at an ordinary renewal.  Configuring it
		 * takes it down first, which drops its routes, and with them
		 * every connection that was using it.
		 */

		if (!lws_dhcpc4_applied(r)) {
			if (lws_plat_ifconfig(r->wsi_raw->io->desc.sockfd,
					      &r->is))
				/*
				 * Problem setting the IP... maybe something
				 * transient like racing with NetworkManager?
				 * Since the sul retries are still around it
				 * will retry
				 */
				return -1;
			r->applied = 1;
		}
		r->held = r->is;

#if defined(LWS_WITH_SYS_ASYNC_DNS)
		/*
		 * Only now we accepted and applied the offer do the DNS
		 * servers it mentioned get pinned into the resolver... the
		 * parser deliberately only collected them, since a packet we
		 * end up rejecting must not be able to steer our name lookups.
		 *
		 * They take the place of the ones the lease before this one
		 * brought, eg, at a renewal.
		 */

		lws_dhcpc_dns_sync(r, &r->is);
#endif

		/* clear timeouts related to the broadcast socket */

		lws_sul_cancel(&r->sul_write);
		lws_sul_cancel(&r->sul_conn);

		lwsl_notice("%s: DHCP configured %s, lease %us\n", __func__,
				(const char *)&r[1], r->is.nums[LWSDH_LEASE_SECS]);
		r->state = LDHC_BOUND;

		/*
		 * The lease is for a time.  At T1 (the server's renewal time,
		 * else half the lease) we go through the exchange again from
		 * the start on a fresh broadcast socket, which keeps the
		 * configuration we have in place until the server answers;
		 * the server ordinarily offers the same address again
		 */
		{
			uint32_t t1 = r->is.nums[LWSDH_RENEWAL_SECS];

			if (!t1 || t1 >= r->is.nums[LWSDH_LEASE_SECS])
				t1 = r->is.nums[LWSDH_LEASE_SECS] / 2;
			if (t1 < 10)
				t1 = 10;
			lws_sul_schedule(r->context, 0, &r->sul_renew,
					 lws_dhcpc4_renew, (lws_usec_t)t1 *
							   LWS_US_PER_SEC);
		}

		/*
		 * What is left is user code, the system state's notifiers and
		 * the lease callback, and either may remove the interface:
		 * r is not ours to touch once they ran.  So the wsi lets go
		 * of r first, and closes on its own when we return, and the
		 * callback is given the lease from a copy.
		 */
		{
			lws_dhcpc_ifstate_t is = r->is;
			void *opaque = r->opaque;
			dhcpc_cb_t cb = r->cb;

			r->wsi_raw = NULL;
			wsi->user_space = NULL;

			lws_state_transition_steps(&wsi->a.context->mgr_system,
						   LWS_SYSTATE_OPERATIONAL);

			cb(opaque, &is);
		}

		return -1; /* close the broadcast wsi */

	case LWS_CALLBACK_RAW_WRITEABLE:

		if (!r)
			break;

		/*
		 * UDP is not reliable, it can be locally dropped, or dropped
		 * by any intermediary or the remote peer.  So even though we
		 * will do the write in a moment, we schedule another request
		 * for rewrite according to the wsi retry policy.
		 *
		 * If the result came before, we'll cancel it in the close flow.
		 *
		 * If we have already reached the end of our concealed retries
		 * in the policy, just close without another write.
		 */
		if (lws_dll2_is_detached(&r->sul_write.list) &&
		    lws_retry_sul_schedule_retry_wsi(wsi, &r->sul_write,
						     lws_dhcpc_retry_write,
						     &r->retry_count_write)) {
			/* we have reached the end of our concealed retries */
			lwsl_warn("%s: concealed retries done, failing\n",
				  __func__);
			goto retry_conn;
		}

		switch (r->state) {
		case LDHC_INIT:
			n = LWSDHC4PDISCOVER;
			goto bcast;

		case LDHC_REQUESTING:
			n = LWSDHC4PREQUEST;

			/* fallthru */
bcast:
			n = lws_dhcpc4_prep(p + 28, (unsigned int)
					(sizeof(pkt) - LWS_PRE - 28), r, n);
			if (n < 0) {
				lwsl_err("%s: failed to prep\n", __func__);
				break;
			}

			m = lws_plat_rawudp_broadcast(p, rawdisc4,
						      LWS_ARRAY_SIZE(rawdisc4),
						      (size_t)(n + 28),
						      r->wsi_raw->io->desc.sockfd,
						      (const char *)&r[1]);
			if (m < 0)
				lwsl_err("%s: Failed to write dhcp client req: "
					 "%d %d, errno %d\n", __func__,
					 n, m, LWS_ERRNO);
			break;
		default:
			break;
		}

		return 0;

retry_conn:
		lws_retry_sul_schedule(wsi->a.context, 0, &r->sul_conn, &bo2,
				       lws_dhcpc4_retry_conn,
				       &r->retry_count_conn);

		return -1;

	default:
		break;
	}

	return 0;
}

/*
 * rx_buffer_size is what the raw-skt role hands to recvfrom()... at the old
 * 128 every DHCP frame was truncated below the minimum size the parser
 * requires, ie, the client could never work.  1500 is the usual LAN MTU and
 * comfortably above the RFC2131 minimum 576-byte datagram.
 */

const struct lws_protocols lws_system_protocol_dhcpc4 =
	{ "lws-dhcp4client", callback_dhcpc4, 0, 1500, 0, NULL, 0 };

/*
 * The renewal time of a bound lease came: start the exchange over, keeping
 * the bound configuration until the server answers
 */
void
lws_dhcpc4_renew(struct lws_sorted_usec_list *sul)
{
	lws_dhcpc_req_t *r = lws_container_of(sul, lws_dhcpc_req_t, sul_renew);

	if (r->state != LDHC_BOUND || r->wsi_raw)
		return;

	lwsl_notice("%s: lease renewal time, renewing %s\n", __func__,
		    (const char *)&r[1]);
	r->state = LDHC_INIT;
	r->retry_count_conn = 0;
	lws_dhcpc4_retry_conn(&r->sul_conn);
}

void
lws_dhcpc4_retry_conn(struct lws_sorted_usec_list *sul)
{
	lws_dhcpc_req_t *r = lws_container_of(sul, lws_dhcpc_req_t, sul_conn);

	if (r->wsi_raw || !lws_dll2_is_detached(&r->sul_conn.list))
		return;

	/* create the UDP socket aimed at the server */

	r->retry_count_write = 0;
	/* on pt 0 with our suls, so all of it is on one thread */
	r->wsi_raw = lws_create_adopt_udp_tsi(r->context->vhost_system,
					      "0.0.0.0", 68, LWS_CAUDP_PF_PACKET |
						      LWS_CAUDP_BROADCAST,
					      "lws-dhcp4client",
					      (const char *)&r[1], NULL, 0,
					      NULL, &bo2, "dhcpc");
	lwsl_debug("%s: created wsi_raw: %s\n", __func__, lws_wsi_tag(r->wsi_raw));
	if (!r->wsi_raw) {
		lwsl_err("%s: unable to create udp skt\n", __func__);

		lws_retry_sul_schedule(r->context, 0, &r->sul_conn, &bo2,
				       lws_dhcpc4_retry_conn,
				       &r->retry_count_conn);

		return;
	}

	/*
	 * Force the network if up, from down so it starts clean... but not
	 * while it carries a lease of ours, eg, at a renewal: down takes its
	 * routes and the connections using them with it
	 */
	if (!r->applied)
		lws_plat_if_up((const char *)&r[1],
			       r->wsi_raw->io->desc.sockfd, 0);
	lws_plat_if_up((const char *)&r[1], r->wsi_raw->io->desc.sockfd, 1);

	r->wsi_raw->user_space = r;
	r->wsi_raw->user_space_externally_allocated = 1;

	lws_get_random(r->wsi_raw->a.context, r->xid, 4);
}

static void
lws_sa46_set_ipv4(lws_dhcpc_req_t *r, unsigned int which, uint8_t *p)
{
	r->is.sa46[which].sa4.sin_family = AF_INET;
	r->is.sa46[which].sa4.sin_addr.s_addr = ntohl(lws_ser_ru32be(p));
}

int
lws_dhcpc4_parse(lws_dhcpc_req_t *r, void *in, size_t len)
{
	uint8_t pkt[LWS_PRE + 576], *p = pkt + LWS_PRE, *end, *q;
	int n, m;

	switch (r->state) {
	case LDHC_INIT:		/* expect DHCPOFFER */
	case LDHC_REQUESTING:	/* expect DHCPACK */
		/*
		 * We should check carefully if we like what we were
		 * sent... anything can spam us with crafted replies.
		 *
		 * We must have the IP + UDP headers, the whole fixed part of
		 * the BOOTP message and the 4-byte magic cookie at +0xec
		 * actually present before we may read any of them... the old
		 * 0x100 minimum left the cookie read up to 12 bytes over the
		 * end of the received packet
		 */
		if (len < LWS_DHCPC4_UHLEN + LWS_DHCPC4_COOKIE_OFS + 4)
			break;

		/*
		 * The PF_PACKET socket sees every inbound IPv4 packet, and the
		 * header skip below is hardcoded for an IPv4 header without
		 * options... so confirm that this really is IPv4, no options,
		 * UDP, and to the DHCP client port, before believing the
		 * offsets mean anything
		 */
		q = (uint8_t *)in;
		if (q[0] != 0x45 || q[9] != IPPROTO_UDP ||
		    lws_ser_ru16be(&q[22]) != 68)
			break;

		p = (uint8_t *)in + LWS_DHCPC4_UHLEN; /* skip to UDP payload */
		if (p[0] != 2 || p[1] != 1 || p[2] != 6)
			break;

		if (memcmp(&p[4], r->xid, 4))	/* must be our xid */
			break;

		if (memcmp(&p[0x1c], r->is.mac, 6)) /* our netif mac? */
			break;

		/* the DHCP magic cookie must be in place */
		if (lws_ser_ru32be(&p[LWS_DHCPC4_COOKIE_OFS]) != 0x63825363)
			break;

		/*
		 * Start from scratch for this packet, so nothing an earlier,
		 * rejected packet set can survive into what we commit
		 */
		memset(r->is.sa46, 0, sizeof(r->is.sa46));

		/* "your" client IP address */
		lws_sa46_set_ipv4(r, LWSDH_SA46_IP, p + 0x10);
		/* IP of next server used in bootstrap */
		lws_sa46_set_ipv4(r, LWSDH_SA46_DHCP_SERVER, p + 0x14);

		/* it looks legit so far... look at the options */

		end = (uint8_t *)in + len;
		p += LWS_DHCPC4_COOKIE_OFS + 4;
		while (p < end) {
			uint8_t c = *p++;
			uint8_t l = 0;

			if (c && c != 0xff) {
				/* pad 0 and EOT 0xff have no length */
				if (p >= end) {
					/*
					 * The code byte was the last byte in
					 * the packet, there's no length byte
					 * to read
					 */
					lwsl_err("%s: trunc opt\n",
							__func__);
					goto broken;
				}
				l = *p++;
				if (!l) {
					lwsl_err("%s: zero length\n",
							__func__);
					goto broken;
				}
				if ((size_t)l > lws_ptr_diff_size_t(end, p)) {
					/* ...nice try... */
					lwsl_err("%s: bad len\n",
							__func__);
					goto broken;
				}
			}

			if (c == 0xff) /* end of options */
				break;

			m = 0;
			switch (c) {
			case LWSDHC4POPT_SUBNET_MASK:
				n = LWSDH_IPV4_SUBNET_MASK;
				goto get_ipv4;

			case LWSDHC4POPT_ROUTER:
				/*
				 * lws_sa46_set_ipv4() reads 4 bytes... these
				 * options are a list of IPv4 addresses, so
				 * anything that isn't a nonzero multiple of 4
				 * is malformed and must not be read from
				 */
				if (l < 4 || (l & 3))
					break;
				lws_sa46_set_ipv4(r, LWSDH_SA46_IPV4_ROUTER, p);
				break;

			case LWSDHC4POPT_TIME_SERVER:
				if (l < 4 || (l & 3))
					break;
				lws_sa46_set_ipv4(r, LWSDH_SA46_NTP_SERVER, p);
				break;

			case LWSDHC4POPT_BROADCAST_ADS:
				n = LWSDH_IPV4_BROADCAST;
				goto get_ipv4;

			case LWSDHC4POPT_LEASE_TIME:
				n = LWSDH_LEASE_SECS;
				goto get_ipv4;

			case LWSDHC4POPT_RENEWAL_TIME: /* AKA T1 */
				n = LWSDH_RENEWAL_SECS;
				goto get_ipv4;

			case LWSDHC4POPT_REBINDING_TIME: /* AKA T2 */
				n = LWSDH_REBINDING_SECS;
				goto get_ipv4;

			case LWSDHC4POPT_DNSERVER:
				if (l < 4 || (l & 3))
					break;
				m = LWSDH_SA46_DNS_SRV_1;
				/*
				 * Just collect them here (at most 4)... we
				 * must not pin them into the resolver until
				 * we decided we accept the packet, or anybody
				 * on the LAN can hijack our DNS with a packet
				 * we are going to reject anyway
				 */
				while (l && m - LWSDH_SA46_DNS_SRV_1 < 4) {
					lws_sa46_set_ipv4(r, (unsigned int)m, p);
					l = (uint8_t)(l - 4);
					p += 4;
					m++;
				}
				break;

			case LWSDHC4POPT_DOMAIN_NAME:
				m = l;
				if (m > (int)sizeof(r->is.domain) - 1)
					m = sizeof(r->is.domain) - 1;
				lws_strnncpy(r->is.domain, (const char *)p,
					 (unsigned int)m, sizeof(r->is.domain));
				break;

			case LWSDHC4POPT_MESSAGE_TYPE:
				/*
				 * Confirm this is the right message
				 * for the state of the negotiation
				 */
				if (r->state == LDHC_INIT && *p != LWSDHC4POFFER)
					goto broken;
				if (r->state == LDHC_REQUESTING &&
				    *p != LWSDHC4PACK)
					goto broken;
				break;

			default:
				break;
			}

			p += l;
			continue;
get_ipv4:
			/*
			 * The address-shaped numbers (mask, broadcast) are
			 * kept as the wire bytes, which is what s_addr wants;
			 * the time-shaped ones (lease, T1, T2) are seconds in
			 * host order, since they are arithmetic for us
			 */
			if (l >= 4) {
				if (n == LWSDH_LEASE_SECS ||
				    n == LWSDH_RENEWAL_SECS ||
				    n == LWSDH_REBINDING_SECS)
					r->is.nums[n] = lws_ser_ru32be(p);
				else
					r->is.nums[n] = ntohl(lws_ser_ru32be(p));
			}
			p += l;
			continue;
broken:
			memset(r->is.sa46, 0, sizeof(r->is.sa46));
			break;
		}

#if defined(_DEBUG)
		/* dump what we have parsed out */

		for (n = 0; n < (int)_LWSDH_NUMS_COUNT; n++) {
			m = (int)ntohl(r->is.nums[n]);
			lwsl_info("%s: %d: 0x%x\n", __func__, n, m);
		}

		for (n = 0; n < (int)_LWSDH_SA46_COUNT; n++) {
			lws_sa46_write_numeric_address(&r->is.sa46[n],
						       (char *)pkt, 48);
			lwsl_info("%s: %d: %s\n", __func__, n, pkt);
		}
#endif

		/*
		 * Having seen everything in there... do we really feel
		 * we could use it?  Everything critical is there?
		 */

		if (!r->is.sa46[LWSDH_SA46_IP].sa4.sin_family ||
		    !r->is.sa46[LWSDH_SA46_DHCP_SERVER].sa4.sin_family ||
		    !r->is.sa46[LWSDH_SA46_IPV4_ROUTER].sa4.sin_family ||
		    !r->is.nums[LWSDH_IPV4_SUBNET_MASK] ||
		    !r->is.nums[LWSDH_LEASE_SECS] ||
		    !r->is.sa46[LWSDH_SA46_DNS_SRV_1].sa4.sin_family) {
			lwsl_notice("%s: rejecting on incomplete\n", __func__);
			memset(r->is.sa46, 0, sizeof(r->is.sa46));
			break;
		}

		/*
		 * Network layout has to be internally consistent...
		 * DHCP server has to be reachable by broadcast and
		 * default route has to be on same subnet
		 */

		if ((r->is.sa46[LWSDH_SA46_IP].sa4.sin_addr.s_addr &
					r->is.nums[LWSDH_IPV4_SUBNET_MASK]) !=
		    (r->is.sa46[LWSDH_SA46_DHCP_SERVER].sa4.sin_addr.s_addr &
				        r->is.nums[LWSDH_IPV4_SUBNET_MASK])) {
			lwsl_notice("%s: rejecting on srv %x reachable on mask %x\n",
					__func__, r->is.sa46[LWSDH_SA46_IP].sa4.sin_addr.s_addr,
					r->is.nums[LWSDH_IPV4_SUBNET_MASK]);
			break;
		}

		if (r->state == LDHC_INIT) {
			/*
			 * An OFFER is not a lease: ask for it with a REQUEST
			 * and only commit to the configuration on the ACK
			 */
			lwsl_info("%s: moving to REQ\n", __func__);
			r->state = LDHC_REQUESTING;
			lws_callback_on_writable(r->wsi_raw);
			break;
		}

		return 0;

	default:
		break;
	}

	return 1;
}

