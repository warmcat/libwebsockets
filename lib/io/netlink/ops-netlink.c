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
 * We mainly focus on the routing table / gateways because those are the
 * elements that decide if we can get on to the internet or not.
 *
 * We also need to understand the source addresses of possible outgoing routes,
 * and follow LINK down (ifconfig down) to clean up routes on the interface idx
 * going down that are not otherwise cleaned.
 */

#include <private-lib-core.h>

#include <asm/types.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#ifndef IFA_FLAGS
#define IFA_FLAGS 8
#endif

//#define lwsl_netlink lwsl_notice
#define lwsl_cx_netlink		lwsl_cx_info
#define lwsl_cx_netlink_debug	lwsl_cx_debug

/*
 * The kernel ends the dump with NLMSG_DONE, at which point the table is
 * complete.  If that never comes, eg, the dump request was refused, stop
 * waiting for it after this long anyway, unless some of it is still waiting
 * to be read.
 */
#define LWS_NL_COLDPLUG_FALLBACK_US	(2 * LWS_US_PER_SEC)

/*
 * NLMSG_OK() / NLMSG_NEXT() with the missing guard: NLMSG_NEXT() advances by
 * the *aligned* nlmsg_len, which can be up to 3 bytes more than the nlmsg_len
 * NLMSG_OK() bounds-checked.  With an unsigned residual (and NLMSG_OK()'s
 * "len >= sizeof(nlmsghdr)" is the only thing that would notice) that wraps
 * and steps past the end of the receive buffer, so require the aligned length
 * to fit as well.
 */

static int
lws_nlmsg_ok(const struct nlmsghdr *h, unsigned int rem)
{
	return rem >= sizeof(*h) && h->nlmsg_len >= sizeof(*h) &&
	       h->nlmsg_len <= rem && NLMSG_ALIGN(h->nlmsg_len) <= rem;
}

static struct nlmsghdr *
lws_nlmsg_next(struct nlmsghdr *h, unsigned int *rem)
{
	unsigned int step = NLMSG_ALIGN(h->nlmsg_len);

	*rem -= step;

	return (struct nlmsghdr *)((uint8_t *)h + step);
}

/*
 * RTA_OK() only promises that the 4-byte attribute header itself is inside
 * the message, ie, the payload may legally be zero-length.  Anything that
 * reads a fixed number of bytes out of RTA_DATA() has to check what actually
 * arrived first.
 */

static size_t
lws_netlink_rta_payload(const struct rtattr *ra)
{
	if (ra->rta_len < RTA_LENGTH(0))
		return 0;

	return (size_t)ra->rta_len - RTA_LENGTH(0);
}

/*
 * How many bytes of address we are entitled to copy out of an attribute for
 * the given family (0 = we don't handle that family)
 */

static size_t
lws_netlink_af_alen(int af)
{
	if (af == AF_INET)
		return 4;
	if (af == AF_INET6)
		return 16;

	return 0;
}

/*
 * Prefix lengths arrive as a u8, ie, up to 255, but they are consumed as a
 * bit count against 4- or 16-byte addresses in lws_sa46_on_net().  Clamp them
 * to the width of the family here, where they enter, so the comparison loop
 * there can't walk off the end of those buffers.
 */

static uint8_t
lws_netlink_prefix_len(int af, unsigned int len)
{
	unsigned int max = af == AF_INET6 ? 128u : 32u;

	return (uint8_t)(len > max ? max : len);
}

static void
lws_netlink_dump_again(struct lws_context *cx);

static void
lws_netlink_coldplug_done_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_context *ctx = lws_container_of(sul, struct lws_context,
						   sul_nl_coldplug);
	struct lws_pollfd pfd;

	/*
	 * The fallback was armed at init, but if creating the context took
	 * longer than it (eg, a slow or loaded host), it expires before the
	 * event loop has read any of the dump.  If the dump is still waiting
	 * to be read, it is not overdue, the loop just didn't get to it yet...
	 * judging by an incomplete table culls connections to destinations
	 * whose routes are still to be read, so give it another period.
	 */

	if (ctx->netlink) {
		pfd.fd		= ctx->netlink->io->desc.sockfd;
		pfd.events	= LWS_POLLIN;
		pfd.revents	= 0;

		if (lws_poll_listen_fd(&pfd) > 0 &&
		    (pfd.revents & LWS_POLLIN)) {
			lwsl_cx_info(ctx, "route dump still unread, waiting");
			lws_sul_schedule(ctx, 0, &ctx->sul_nl_coldplug,
					 lws_netlink_coldplug_done_cb,
					 LWS_NL_COLDPLUG_FALLBACK_US);
			return;
		}

		if (ctx->nl_dump_again) {
			/*
			 * We were waiting for the end of a dump that was
			 * still running, to ask for all the routes again, but
			 * it never came, eg, it was in what was lost
			 */
			lws_netlink_dump_again(ctx);
			return;
		}
	}

	ctx->nl_initial_done = 1;
#if defined(LWS_WITH_SYS_STATE)
	/* if nothing is there to intercept anything, go all the way */
	lws_state_transition_steps(&ctx->mgr_system, LWS_SYSTATE_OPERATIONAL);
#endif
}

struct nl_req_s {
	struct nlmsghdr hdr;
	struct rtmsg gen;
};

/*
 * Ask the kernel for all the routes it has.  The answer comes over many
 * reads, ending with NLMSG_DONE, see the POLLIN handler.  Asking needs no
 * privileges.
 */

static int
lws_netlink_request_dump(struct lws_context *cx, struct lws *wsi)
{
	struct sockaddr_nl sanl;
	struct nl_req_s req;
	struct msghdr msg;
	struct iovec iov;

	memset(&sanl, 0, sizeof(sanl));
	memset(&msg, 0, sizeof(msg));
	memset(&req, 0, sizeof(req));

	sanl.nl_family		= AF_NETLINK;

	req.hdr.nlmsg_len	= NLMSG_LENGTH(sizeof(req.gen));
	req.hdr.nlmsg_type	= RTM_GETROUTE;
	req.hdr.nlmsg_flags	= NLM_F_REQUEST | NLM_F_DUMP;
	/*
	 * Each request has its own sequence number, which the kernel's replies
	 * to it carry back, so we can tell the end of this dump from the end
	 * of one still running from before.  Route change notifications we
	 * didn't ask for come with 0.
	 */
	if (!++cx->nl_dump_seq)
		cx->nl_dump_seq = 1;
	req.hdr.nlmsg_seq	= cx->nl_dump_seq;
	req.hdr.nlmsg_pid	= (uint32_t)getpid();
	req.gen.rtm_family	= AF_PACKET;
	req.gen.rtm_table	= RT_TABLE_DEFAULT;

	iov.iov_base		= &req;
	iov.iov_len		= req.hdr.nlmsg_len;
	msg.msg_iov		= &iov;
	msg.msg_iovlen		= 1;
	msg.msg_name		= &sanl;
	msg.msg_namelen		= sizeof(sanl);

	/*
	 * Until it's all here, the table isn't used to judge anything.  If
	 * the end of the dump never comes, eg, the request couldn't be sent,
	 * don't wait for it forever.
	 */
	cx->nl_initial_done = 0;
	lws_context_lock(cx, __func__);
	lws_sul_schedule(cx, 0, &cx->sul_nl_coldplug,
			 lws_netlink_coldplug_done_cb,
			 LWS_NL_COLDPLUG_FALLBACK_US);
	lws_context_unlock(cx);

	if (sendmsg(wsi->io->desc.sockfd, (struct msghdr *)&msg, 0) < 0) {
		lwsl_cx_notice(cx, "rt dump req failed, errno %d", LWS_ERRNO);
		return 1;
	}

	return 0;
}

/*
 * Forget the routes we have and ask for all of them again, like at init.
 * Until they are all here again, the table isn't used to judge whether a
 * connection still has a route.
 */

static void
lws_netlink_dump_again(struct lws_context *cx)
{
	struct lws_context_per_thread *pt = &cx->pt[(int)cx->netlink->tsi];

	cx->nl_dump_again = 0;

	lws_pt_lock(pt, __func__);
	_lws_route_table_empty(pt);
	lws_pt_unlock(pt);

	lws_netlink_request_dump(cx, cx->netlink);
}

/*
 * The kernel dropped route messages on the way to us (ENOBUFS), eg, a burst
 * from many interfaces coming up at once overflowed our socket.  The table
 * we have has missed some changes and can't be trusted, so get the whole
 * thing again.
 *
 * If what was lost was part of a dump that is still running, the kernel
 * refuses to start another until it ends (EBUSY), and we ask again then, see
 * NLMSG_ERROR in the POLLIN handler.
 */

static void
lws_netlink_resync(struct lws_context *cx)
{
	lwsl_cx_warn(cx, "route messages were lost, getting all the routes "
			 "again");

	lws_netlink_dump_again(cx);
}

/*
 * Act on the route messages in the n bytes at h, which came from the kernel
 */

static void
lws_netlink_rx(struct lws_context_per_thread *pt, struct nlmsghdr *h,
	       unsigned int n)
{
	struct lws_context	*cx = pt->context;
#if defined(_DEBUG)
	uint8_t			route_change = 0;
#endif
#if defined(LWS_WITH_SYS_SMD)
	uint8_t			gateway_change = 0;
#endif
	lws_route_t		robj, *rou;
	unsigned int		removed;
#if defined(LWS_WITH_SERVER)
	uint8_t			addr_change = 0;
#endif
	char			buf[72];

	/* we can get a bunch of messages coalesced in one read*/

	for ( ; lws_nlmsg_ok(h, n); h = lws_nlmsg_next(h, &n)) {
		struct ifaddrmsg *ifam;
		struct rtattr *ra;
		struct rtmsg *rm;
#if (_LWS_ENABLED_LOGS & LLL_INFO)
		struct ndmsg *nd;
#endif
		unsigned int ra_len;
		uint8_t *p;

		struct ifinfomsg *ifi;
		struct rtattr *attribute;
		unsigned int len;
		size_t alen;

		lwsl_cx_netlink(cx, "RTM %d", h->nlmsg_type);

		memset(&robj, 0, sizeof(robj));
		robj.if_idx = -1;
		robj.priority = -1;
		rm = (struct rtmsg *)NLMSG_DATA(h);

		/*
		 * We have to care about NEWLINK so we can understand when a
		 * network interface went down, and clear the related routes.
		 *
		 * We don't get individual DELROUTEs for these.
		 */

		switch (h->nlmsg_type) {
		case RTM_NEWLINK:

			/*
			 * NLMSG_OK() only guaranteed the 16-byte nlmsghdr...
			 * without this, the len computation below underflows
			 * and the attribute walk runs off the end of s[]
			 */

			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*ifi))) {
				lwsl_cx_notice(cx, "NEWLINK too short");
				continue;
			}

			ifi = NLMSG_DATA(h);
			len = (unsigned int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi)));

			/* loop over all attributes for the NEWLINK message */
			for (attribute = IFLA_RTA(ifi); RTA_OK(attribute, len);
					 attribute = RTA_NEXT(attribute, len)) {
				lwsl_cx_netlink(cx, "if attr %d",
					    (int)attribute->rta_type);
				switch(attribute->rta_type) {
				case IFLA_IFNAME:
					/*
					 * the name is not required to be
					 * NUL-terminated, so don't %s it raw
					 */
					alen = lws_netlink_rta_payload(attribute);
					if (alen > sizeof(buf) - 1)
						alen = sizeof(buf) - 1;
					memcpy(buf, RTA_DATA(attribute), alen);
					buf[alen] = '\0';
					lwsl_cx_netlink(cx, "NETLINK ifidx %d : %s",
						     ifi->ifi_index, buf);
					break;
				default:
					break;
				} /* switch */
			} /* for loop */

			lwsl_cx_netlink(cx, "NEWLINK ifi_index %d, flags 0x%x",
					ifi->ifi_index, ifi->ifi_flags);

			/*
			 * Despite "New"link this is actually telling us there
			 * is some change on the network interface IFF_ state
			 */

			if (!(ifi->ifi_flags & IFF_UP)) {
				/*
				 * Interface is down, so scrub all routes that
				 * applied to it
				 */
				lwsl_cx_netlink(cx, "NEWLINK: ifdown %d",
						ifi->ifi_index);
				lws_context_lock(cx, __func__); /* cx { */
				_lws_route_table_ifdown(pt, ifi->ifi_index);
				lws_context_unlock(cx); /* ------- } cx */
			}
			continue; /* ie, not break, no second half */

		case RTM_NEWADDR:
		case RTM_DELADDR:

			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*ifam))) {
				lwsl_cx_notice(cx, "NEWADDR too short");
				continue;
			}

			ifam = (struct ifaddrmsg *)NLMSG_DATA(h);

			robj.source_ads = 1;
			robj.dest_len = lws_netlink_prefix_len(ifam->ifa_family,
							ifam->ifa_prefixlen);
			robj.if_idx = (int)ifam->ifa_index;
			robj.scope = ifam->ifa_scope;
			robj.ifa_flags = ifam->ifa_flags;
			robj.dest.sa4.sin_family = ifam->ifa_family;

			/* address attributes */
			ra = (struct rtattr *)IFA_RTA(ifam);
			ra_len = (unsigned int)IFA_PAYLOAD(h);

			lwsl_cx_netlink(cx, "%s",
				h->nlmsg_type == RTM_NEWADDR ? "NEWADDR" : "DELADDR");

			// Parse attributes.
			for ( ; RTA_OK(ra, ra_len); ra = RTA_NEXT(ra, ra_len)) {
				//lwsl_cx_netlink_debug(cx, "%s: IFA %d\n", __func__, ra->rta_type);
				switch (ra->rta_type) {
				case IFA_LOCAL:
					// Local address
					alen = lws_netlink_af_alen(rm->rtm_family);
					if (!alen || lws_netlink_rta_payload(ra) < alen)
						break;
					lws_sa46_copy_address(&robj.src, RTA_DATA(ra), rm->rtm_family);
					robj.src_len = lws_netlink_prefix_len(
							rm->rtm_family, rm->rtm_src_len);
					lws_sa46_write_numeric_address(&robj.src, buf, sizeof(buf));
					lwsl_cx_netlink_debug(cx, "IFA_LOCAL: %s/%d", buf, robj.src_len);
					break;
				case IFA_ADDRESS:
					// Prefix address, not local interface.
					alen = lws_netlink_af_alen(rm->rtm_family);
					if (!alen || lws_netlink_rta_payload(ra) < alen)
						break;
					lws_sa46_copy_address(&robj.dest, RTA_DATA(ra),	rm->rtm_family);
					robj.dest_len = lws_netlink_prefix_len(
							rm->rtm_family, rm->rtm_dst_len);
					lws_sa46_write_numeric_address(&robj.dest, buf, sizeof(buf));
					lwsl_cx_netlink_debug(cx, "IFA_ADDRESS: %s/%d", buf, robj.dest_len);
					break;
				case IFA_FLAGS:
					if (lws_netlink_rta_payload(ra) < sizeof(unsigned int))
						break;
					lwsl_cx_netlink_debug(cx, "IFA_FLAGS: 0x%x (not handled)",
							*(unsigned int*)RTA_DATA(ra));
					break;
				case IFA_BROADCAST:
					lwsl_cx_netlink_debug(cx, "IFA_BROADCAST (not handled)");
					break;
				case IFA_ANYCAST:
					lwsl_cx_netlink_debug(cx, "IFA_ANYCAST (not handled)");
					break;
				case IFA_CACHEINFO:
					lwsl_cx_netlink_debug(cx, "IFA_CACHEINFO (not handled)");
					break;
				case IFA_LABEL:
					/* the label need not be NUL-terminated */
					alen = lws_netlink_rta_payload(ra);
					if (alen > sizeof(buf) - 1)
						alen = sizeof(buf) - 1;
					memcpy(buf, RTA_DATA(ra), alen);
					buf[alen] = '\0';
					lwsl_cx_netlink_debug(cx, "IFA_LABEL: %s (not used)", buf);
					break;
				default:
					lwsl_cx_netlink_debug(cx, "unknown IFA attr type %d", ra->rta_type);
					break;
				}
				//lwsl_cx_debug(cx, "rta payload length: %ld", RTA_PAYLOAD(ra));
			} /* for */

			/*
			 * almost nothing interesting within IFA_* attributes:
			 * so skip it and goto to the second half
			 */
			goto second_half;

		case RTM_NEWROUTE:
		case RTM_DELROUTE:

			lwsl_cx_netlink(cx, "%s",
				     h->nlmsg_type == RTM_NEWROUTE ?
						     "NEWROUTE" : "DELROUTE");

			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*rm))) {
				lwsl_cx_notice(cx, "NEWROUTE too short");
				continue;
			}

			/* route attributes */
			ra = (struct rtattr *)RTM_RTA(rm);
			ra_len = (unsigned int)RTM_PAYLOAD(h);
			break;

		case RTM_DELNEIGH:
		case RTM_NEWNEIGH:
			lwsl_cx_netlink(cx, "%s", h->nlmsg_type ==
						RTM_NEWNEIGH ? "NEWNEIGH" :
							       "DELNEIGH");

			/* struct ndmsg is the same size as struct rtmsg */

			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*rm))) {
				lwsl_cx_notice(cx, "NEWNEIGH too short");
				continue;
			}
#if (_LWS_ENABLED_LOGS & LLL_INFO)
			nd = (struct ndmsg *)rm;
			lwsl_cx_netlink(cx, "fam %u, ifidx %u, flags 0x%x",
				    nd->ndm_family, nd->ndm_ifindex,
				    nd->ndm_flags);
#endif
			ra = (struct rtattr *)RTM_RTA(rm);
			ra_len = (unsigned int)RTM_PAYLOAD(h);
			for ( ; RTA_OK(ra, ra_len); ra = RTA_NEXT(ra, ra_len)) {
				lwsl_cx_netlink(cx, "atr %d", ra->rta_type);
				switch (ra->rta_type) {
				case NDA_DST:
					lwsl_cx_netlink(cx, "dst len %d",
							ra->rta_len);
					break;
				}
			}
			lws_context_lock(cx, __func__); /* --------- cx { */
			_lws_route_cull(cx, 0);
			lws_context_unlock(cx); /* ----------------- } cx */
			continue;

		case NLMSG_DONE:
		case NLMSG_ERROR:
			if (!h->nlmsg_seq || pt != &cx->pt[0])
				continue;

			if (h->nlmsg_type == NLMSG_ERROR &&
			    h->nlmsg_seq == cx->nl_dump_seq &&
			    h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
			    ((struct nlmsgerr *)NLMSG_DATA(h))->error == -EBUSY) {
				/*
				 * We lost part of a dump that is still
				 * running, and the kernel does one at a time:
				 * ask again when that one ends
				 */
				lwsl_cx_netlink(cx, "route dump still running, "
						    "asking again when it ends");
				cx->nl_dump_again = 1;
				continue;
			}

			if (h->nlmsg_seq != cx->nl_dump_seq) {
				/* the end of a dump from before */
				if (cx->nl_dump_again)
					lws_netlink_dump_again(cx);
				continue;
			}

			/*
			 * The end of the existing routes we asked for, or the
			 * kernel declining to give them: either way the table
			 * is as complete as it is going to get, so we can
			 * start judging connections by it.
			 *
			 * The dump can arrive over many reads, with event loop
			 * activity between them, so a quiet spell is no sign
			 * of its end... judging by a part-delivered table culls
			 * connections to destinations whose routes are yet to
			 * come, eg, ::1 when only the ipv4 routes are in.
			 */
			if (!cx->nl_initial_done) {
				lwsl_cx_netlink(cx, "coldplug dump ended (%s)",
						h->nlmsg_type == NLMSG_DONE ?
							"done" : "error");
				lws_context_lock(cx, __func__);
				lws_sul_schedule(cx, 0, &cx->sul_nl_coldplug,
						 lws_netlink_coldplug_done_cb, 1);
				lws_context_unlock(cx);
			}
			continue;

		default:
			lwsl_cx_netlink(cx, "*** Unknown RTM_%d",
					h->nlmsg_type);
			continue;
		} /* switch */

		robj.proto = rm->rtm_protocol;
		/*
		 * Ids over 255 don't fit in rtm_table, it says RT_TABLE_COMPAT
		 * for them then, and RTA_TABLE has the real id
		 */
		robj.table = rm->rtm_table;

		// iterate over route attributes
		for ( ; RTA_OK(ra, ra_len); ra = RTA_NEXT(ra, ra_len)) {
			// lwsl_netlink("%s: atr %d\n", __func__, ra->rta_type);
			switch (ra->rta_type) {
			case RTA_PREFSRC: /* protocol ads: preferred src ads */
			case RTA_SRC:
				alen = lws_netlink_af_alen(rm->rtm_family);
				if (!alen || lws_netlink_rta_payload(ra) < alen)
					break;
				lws_sa46_copy_address(&robj.src, RTA_DATA(ra),
							rm->rtm_family);
				robj.src_len = lws_netlink_prefix_len(
						rm->rtm_family, rm->rtm_src_len);
				lws_sa46_write_numeric_address(&robj.src, buf, sizeof(buf));
				if (ra->rta_type == RTA_SRC)
					lwsl_cx_netlink_debug(cx, "RTA_SRC: %s/%d", buf, robj.src_len);
				else
					lwsl_cx_netlink_debug(cx, "RTA_PREFSRC: %s/%d", buf, robj.src_len);
				break;
			case RTA_DST:
				alen = lws_netlink_af_alen(rm->rtm_family);
				if (!alen || lws_netlink_rta_payload(ra) < alen)
					break;

				/* check if is local addr -> considering it as src addr too */
				if (rm->rtm_type == RTN_LOCAL &&
				    ((rm->rtm_family == AF_INET && rm->rtm_dst_len == 32) ||
				     (rm->rtm_family == AF_INET6 && rm->rtm_dst_len == 128))) {
					lws_sa46_copy_address(&robj.src, RTA_DATA(ra),
							rm->rtm_family);
					lwsl_cx_netlink_debug(cx, "Local addr: RTA_DST -> added to RTA_SRC");
				}

				lws_sa46_copy_address(&robj.dest, RTA_DATA(ra),
						      rm->rtm_family);
				robj.dest_len = lws_netlink_prefix_len(
						rm->rtm_family, rm->rtm_dst_len);
				lws_sa46_write_numeric_address(&robj.dest, buf, sizeof(buf));
				lwsl_cx_netlink_debug(cx, "RTA_DST: %s/%d", buf, robj.dest_len);
				break;
			case RTA_GATEWAY:
				alen = lws_netlink_af_alen(rm->rtm_family);
				if (!alen || lws_netlink_rta_payload(ra) < alen)
					break;
				lws_sa46_copy_address(&robj.gateway, RTA_DATA(ra),
						      rm->rtm_family);

				lws_sa46_write_numeric_address(&robj.gateway, buf, sizeof(buf));
				lwsl_cx_netlink_debug(cx, "RTA_GATEWAY: %s", buf);
#if defined(LWS_WITH_SYS_SMD)
				gateway_change = 1;
#endif
				break;
			case RTA_IIF: /* int: input interface index */
			case RTA_OIF: /* int: output interface index */
				if (lws_netlink_rta_payload(ra) < sizeof(int))
					break;
				robj.if_idx = *(int *)RTA_DATA(ra);
				lwsl_cx_netlink_debug(cx, "RTA_IIF/RTA_OIF: %d", robj.if_idx);
				break;
			case RTA_PRIORITY: /* int: priority of route */
				if (lws_netlink_rta_payload(ra) < 4)
					break;
				p = RTA_DATA(ra);
				robj.priority = p[3] << 24 | p[2] << 16 |
						 p[1] << 8  | p[0];
				lwsl_cx_netlink_debug(cx, "RTA_PRIORITY: %d", robj.priority);
				break;
			case RTA_CACHEINFO: /* struct rta_cacheinfo */
				lwsl_cx_netlink_debug(cx, "RTA_CACHEINFO (not handled)");
				break;
#if defined(LWS_HAVE_RTA_PREF)
			case RTA_PREF: /* char: RFC4191 v6 router preference */
				lwsl_cx_netlink_debug(cx, "RTA_PREF (not handled)");
				break;
#endif
			case RTA_TABLE: /* u32: the table the route is in */
				if (lws_netlink_rta_payload(ra) < sizeof(uint32_t))
					break;
				memcpy(&robj.table, RTA_DATA(ra), sizeof(robj.table));
				lwsl_cx_netlink_debug(cx, "RTA_TABLE: %u",
						      (unsigned int)robj.table);
				break;

			default:
				lwsl_cx_netlink_debug(cx, "unknown attr type %d", ra->rta_type);
				break;
			}
			//lwsl_cx_debug(cx, "rta payload length: %ld", RTA_PAYLOAD(ra));
		} /* for */

		/*
		 * The kernel leaves out RTA_DST for a default route.  One via a
		 * gateway still says by that which family it is for, but one
		 * on a point-to-point link has no gateway, eg, wg-quick's
		 * "::/0 dev wg0", and would say nothing.  Give every default
		 * route the unspecified address of its family as its dest,
		 * normalized like any other address it carries.
		 */
		if (!robj.dest.sa4.sin_family && !rm->rtm_dst_len &&
		    lws_netlink_af_alen(rm->rtm_family)) {
			static const uint8_t unspec[16];

			lws_sa46_copy_address(&robj.dest, unspec,
					      rm->rtm_family);
			robj.dest_len = 0;
		}

		/*
		 * the second half, once all the attributes were collected
		 */
second_half:
		switch (h->nlmsg_type) {

		case RTM_DELROUTE:
			/*
			 * Only the route the kernel deleted goes: it is the one
			 * in the same table, to the same network, the same way.
			 * Others on the same interface stay, eg, the local
			 * table's route to our own address there when a policy
			 * routing table holding a copy of the main table's
			 * routes is flushed.
			 *
			 * This will also take down wsi marked as using it
			 */
			lwsl_cx_netlink(cx, "DELROUTE: table %u, if_idx %d",
					(unsigned int)robj.table, robj.if_idx);
			lws_context_lock(cx, __func__); /* --------- cx { */
			_lws_route_remove(pt, &robj, LRR_SAME_ROUTE);
			lws_context_unlock(cx); /* ----------------- } cx */
			goto inform_l;

		case RTM_NEWROUTE:

			/*
			 * We don't want any routing debris like /32 or broadcast
			 * in our routing table... we will collect source addresses
			 * bound to interfaces via NEWADDR
			 */
			if (rm->rtm_type != RTN_UNICAST
			    && rm->rtm_type != RTN_LOCAL) {
				lwsl_cx_netlink(cx, "NEWROUTE: IGNORED (%s)",
				    rm->rtm_type == RTN_BROADCAST 	? "broadcast" :
				    rm->rtm_type == RTN_ANYCAST   	? "anycast" :
				    rm->rtm_type == RTN_MULTICAST 	? "multicast" :
				    rm->rtm_type == RTN_UNREACHABLE 	? "unreachable" :
				    rm->rtm_type == RTN_NAT		? "nat" :
				    rm->rtm_type == RTN_UNSPEC    	? "unspecified" :
									  "other");
				break;
			}

			if (rm->rtm_flags & RTM_F_CLONED) {
				lwsl_cx_netlink(cx, "NEWROUTE: IGNORED (cloned)");
				break;
			}

			lwsl_cx_netlink(cx, "NEWROUTE: ACCEPTED (if_idx %d)",
					robj.if_idx);

#if defined(_DEBUG)
			_lws_routing_entry_dump(cx, &robj);
#endif

			/*
			 * 1. Allocate new route for linked-list.
			 *    (robj is on stack, do NOT use)
			 */    
			rou = lws_malloc(sizeof(*rou), __func__);
			if (!rou) {
				lwsl_cx_err(cx, "oom");
				return;
			}
			*rou = robj;

			/*
			 * 2. Remove duplicates and add route, under the context
			 * lock, since the table is the context's
			 */
			lws_context_lock(cx, __func__); /* --------- cx { */

			if (_lws_route_find_same(pt, &robj)) {
				/* nothing changed, leave its wsi alone */
				lws_context_unlock(cx); /* --------- } cx */
				lws_free(rou);
				lwsl_cx_netlink(cx, "NEWROUTE: already have it");
				break;
			}

			/*
			 * Is robj already in the routing table?  Then this
			 * one takes its place.
			 *
			 * Routes with another priority are different routes,
			 * which the kernel deletes one by one, and so are the
			 * same routes in another table, eg, a policy routing
			 * table holding a copy of the main table's routes:
			 * replacing those would take down the wsi using them.
			 *
			 * A route replaced, eg, "ip route replace", comes with
			 * NLM_F_REPLACE and no DELROUTE for the route it
			 * replaced, which may have had another gateway or
			 * interface.
			 */
			_lws_route_remove(pt, &robj,
				(h->nlmsg_flags & NLM_F_REPLACE) ?
					LRR_MATCH_DST | LRR_MATCH_DST_LEN |
					LRR_MATCH_TABLE | LRR_IGNORE_GW |
					LRR_IGNORE_IF : LRR_SAME_ROUTE);

			/* add route to linked-list */
			rou->uidx = _lws_route_get_uidx(cx);
			lws_dll2_add_tail(&rou->list, &cx->routing_table);

			lwsl_cx_netlink_debug(cx, "route list size %u",
				(unsigned int)lws_dll2_count(&cx->routing_table));

			/*
			 * 3. Close anything we can't reach any more due to the
			 * removal
			 */
			_lws_route_cull(cx, 0);
			lws_context_unlock(cx); /* ----------------- } cx */

inform_l:
#if defined(_DEBUG)
			route_change = 1;
#endif
#if defined(LWS_WITH_SYS_SMD)
			/*
			 * Reflect the route add / del event using SMD.
			 * Participants interested can refer to the pt
			 * routing table
			 */
			(void)lws_smd_msg_printf(cx, LWSSMDCL_NETWORK,
				   "{\"rt\":\"%s\"}\n",
				   (h->nlmsg_type == RTM_NEWROUTE) ?
						"add" : "del");
#endif

			break;

		case RTM_DELADDR:
			lwsl_cx_notice(cx, "DELADDR");
#if defined(_DEBUG)
			_lws_routing_entry_dump(cx, &robj);
#endif
#if defined(LWS_WITH_SERVER)
			addr_change = 1;
#endif
			lws_context_lock(cx, __func__); /* --------- cx { */
			removed = lws_dll2_count(&cx->routing_table);
			_lws_route_remove(pt, &robj, LRR_MATCH_SRC | LRR_IGNORE_PRI);
			removed -= lws_dll2_count(&cx->routing_table);
			_lws_route_cull(cx, 0);
			lws_context_unlock(cx); /* ----------------- } cx */
			if (removed > 0)
				goto inform_l;
			break;

		case RTM_NEWADDR:
			lwsl_cx_netlink(cx, "NEWADDR (nothing to do)");
#if defined(_DEBUG)
			_lws_routing_entry_dump(cx, &robj);
#endif
			/*
			 * An address alone does not provide new routes.
			 * NEWADDR will happen when the DHCP lease is being
			 * renewed, and will likely not change any routes.
			 * But a vhost listening on the iface may have to
			 * listen on the new address.
			 */
#if defined(LWS_WITH_SERVER)
			addr_change = 1;
#endif
			break;

		default:
			// lwsl_info("%s: unknown msg type %d\n", __func__,
			//		h->nlmsg_type);
			break;
		}
	} /* message iterator */

#if defined(LWS_WITH_SERVER)
	/* once for all the address messages of this read */
	if (addr_change)
		lws_vhost_iface_addr_change(cx);
#endif

#if defined(LWS_WITH_SYS_SMD)
	if (gateway_change)
		/*
		 * If a route with a gw was added or deleted, retrigger captive
		 * portal detection if we have that
		 */
		(void)lws_smd_msg_printf(cx, LWSSMDCL_NETWORK,
				   "{\"trigger\": \"cpdcheck\", "
				   "\"src\":\"gw-change\"}");
#endif

#if defined(_DEBUG)
	if (route_change) {
		lws_context_lock(cx, __func__);
		_lws_routing_table_dump(cx);
		lws_context_unlock(cx);
	}
#endif
}

static lws_handling_result_t
rops_handle_POLLIN_netlink(struct lws_context_per_thread *pt, struct lws *wsi,
			   struct lws_pollfd *pollfd)
{
	struct lws_context	*cx = pt->context;
	uint32_t		s[1024]; /* aligned for the nlmsghdr */
	struct sockaddr_nl	nladdr;
	struct msghdr		msg;
	struct iovec		iov;
	ssize_t			nr;

	if (!(pollfd->revents & LWS_POLLIN))
		return LWS_HPI_RET_HANDLED;

	memset(&msg, 0, sizeof(msg));

	iov.iov_base		= (void *)s;
	iov.iov_len		= sizeof(s);

	msg.msg_name		= (void *)&(nladdr);
	msg.msg_namelen		= sizeof(nladdr);

	msg.msg_iov		= &iov;
	msg.msg_iovlen		= 1;

	nr = recvmsg(wsi->io->desc.sockfd, &msg, 0);
	if (nr < 0 || lws_fi(&cx->fic, "netlink_lost")) {
		/* the fault: what we read is lost, as if it had overflowed */
		int e = nr < 0 ? LWS_ERRNO : ENOBUFS;

		if (e == LWS_EAGAIN || e == LWS_EINTR)
			return LWS_HPI_RET_HANDLED;

		if (e == ENOBUFS) {
			lws_netlink_resync(cx);
			return LWS_HPI_RET_HANDLED;
		}

		lwsl_cx_notice(cx, "recvmsg failed, errno %d", e);

		return LWS_HPI_RET_PLEASE_CLOSE_ME;
	}

	/*
	 * Only the kernel (netlink port id 0) is allowed to tell us about
	 * routing changes... otherwise any local peer that can unicast to our
	 * netlink port could poison the routing table and get us to close
	 * live connections.
	 */

	if (msg.msg_namelen >= sizeof(nladdr) && nladdr.nl_pid) {
		lwsl_cx_notice(cx, "ignoring netlink msg from pid %u",
			       (unsigned int)nladdr.nl_pid);

		return LWS_HPI_RET_HANDLED;
	}

	// lwsl_hexdump_notice(s, (size_t)nr);

	lws_netlink_rx(pt, (struct nlmsghdr *)s, (unsigned int)nr);

	return LWS_HPI_RET_HANDLED;
}

int
lws_netlink_inject(struct lws_context *cx, const void *buf, size_t len)
{
	uint32_t *s;

	/* no more than the kernel's biggest netlink read would bring */
	if (!len || len > 32768)
		return 1;

	/* a copy, so the messages are aligned however buf is */

	s = lws_malloc(len, __func__);
	if (!s)
		return 1;

	memcpy(s, buf, len);
	lws_netlink_rx(&cx->pt[0], (struct nlmsghdr *)s, (unsigned int)len);
	lws_free(s);

	return 0;
}

int
rops_pt_init_destroy_netlink(struct lws_context *context,
			     const struct lws_context_creation_info *info,
			     struct lws_context_per_thread *pt, int destroy)
{
	struct sockaddr_nl sanl;
	struct lws *wsi;
	int ret = 1, rcvbuf = 1024 * 1024;

	if (destroy) {

		/*
		 * pt netlink wsi closed + freed as part of pt's destroy
		 * wsi mass close, just need to take down the routing table
		 */
		_lws_route_table_empty(pt);

		return 0;
	}

	if (context->netlink)
		return 0;

	if (pt > &context->pt[0])
		/* we can only have one netlink socket */
		return 0;

	lwsl_cx_info(context, "creating netlink skt");

	/*
	 * We want a netlink socket per pt as well
	 */

	lws_context_lock(context, __func__);
	wsi = __lws_wsi_create_with_role(context, (int)(pt - &context->pt[0]),
				       &role_ops_netlink, NULL);
	lws_context_unlock(context);
	if (!wsi)
		goto bail;

	wsi->io->desc.sockfd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (wsi->io->desc.sockfd == LWS_SOCK_INVALID) {
		lwsl_cx_err(context, "unable to open netlink");
		goto bail1;
	}

	lws_plat_set_nonblocking(wsi->io->desc.sockfd);

	/*
	 * Many interfaces coming up at once, eg, a host starting a batch of
	 * VMs, can send more route messages than the default buffer holds,
	 * and the kernel drops the rest.  We get them all again when that
	 * happens, but ask for room to make it rarer.  The kernel caps it at
	 * its rmem_max, which is fine.
	 */
	if (setsockopt(wsi->io->desc.sockfd, SOL_SOCKET, SO_RCVBUF,
		       &rcvbuf, sizeof(rcvbuf)))
		lwsl_cx_info(context, "unable to set netlink rcvbuf");

	__lws_lc_tag(context, &context->lcg[LWSLCG_VHOST], &wsi->lc,
			"netlink");

	memset(&sanl, 0, sizeof(sanl));
	sanl.nl_family		= AF_NETLINK;
	sanl.nl_groups		= RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV4_IFADDR
#if defined(LWS_WITH_IPV6)
				  | RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_IFADDR
#endif
				 ;

	if (lws_fi(&context->fic, "netlink_bind") ||
	    bind(wsi->io->desc.sockfd, (struct sockaddr*)&sanl, sizeof(sanl)) < 0) {
		lwsl_cx_warn(context, "netlink bind failed");
		ret = 0; /* some systems deny access, just ignore */
		goto bail2;
	}

	context->netlink = wsi;
	if (lws_wsi_inject_to_loop(pt, wsi))
		goto bail2;

/*	if (lws_change_pollfd(wsi, 0, LWS_POLLIN)) {
		lwsl_err("%s: pollfd in fail\n", __func__);
		goto bail2;
	}
*/
	/*
	 * Since we're starting the PT, ask to be sent all the existing routes.
	 * Responses are going to come asynchronously, let's block moving
	 * off state IFACE_COLDPLUG until we have had them all, ie, the dump's
	 * NLMSG_DONE.  This is important since if we don't hold there, when we
	 * do get the responses we may cull any ongoing connections as
	 * unroutable otherwise.
	 */

	lwsl_cx_debug(context, "starting netlink coldplug wait");
	lws_netlink_request_dump(context, wsi);

	return 0;

bail2:
	__lws_lc_untag(wsi->a.context, &wsi->lc);
	compatible_close(wsi->io->desc.sockfd);
bail1:
	lws_dll2_remove(&wsi->pre_natal);
	lws_free(wsi);
bail:
	return ret;
}

static const lws_rops_t rops_table_netlink[] = {
	/*  1 */ { .pt_init_destroy	= rops_pt_init_destroy_netlink },
	/*  2 */ { .handle_POLLIN	= rops_handle_POLLIN_netlink },
};

const struct lws_role_ops role_ops_netlink = {
	/* role name */			"netlink",
	/* alpn id */			NULL,

	/* rops_table */		rops_table_netlink,
	/* rops_idx */			{
	  /* LWS_ROPS_check_upgrades */
	  /* LWS_ROPS_pt_init_destroy */		0x00, 0x01,
	  /* LWS_ROPS_init_vhost */
	  /* LWS_ROPS_destroy_vhost */			0x00, 0x00,
	  /* LWS_ROPS_service_flag_pending */
	  /* LWS_ROPS_handle_POLLIN */			0x00, 0x02,
	  /* LWS_ROPS_handle_POLLOUT */
	  /* LWS_ROPS_perform_user_POLLOUT */		0x00, 0x00,
	  /* LWS_ROPS_callback_on_writable */
	  /* LWS_ROPS_tx_credit */			0x00, 0x00,
	  /* LWS_ROPS_write_role_protocol */
	  /* LWS_ROPS_encapsulation_parent */		0x00, 0x00,
	  /* LWS_ROPS_alpn_negotiated */
	  /* LWS_ROPS_close_via_role_protocol */	0x00, 0x00,
	  /* LWS_ROPS_close_role */
	  /* LWS_ROPS_close_kill_connection */		0x00, 0x00,
	  /* LWS_ROPS_destroy_role */
	  /* LWS_ROPS_adoption_bind */			0x00, 0x00,
	  /* LWS_ROPS_client_bind */
	  /* LWS_ROPS_issue_keepalive */		0x00, 0x00,
					},

	/* adoption_cb clnt, srv */	{ 0, 0 },
	/* rx_cb clnt, srv */		{ 0, 0 },
	/* writeable cb clnt, srv */	{ 0, 0 },
	/* close cb clnt, srv */	{ 0, 0 },
	/* protocol_bind_cb c,s */	{ 0, 0 },
	/* protocol_unbind_cb c,s */	{ 0, 0 },
	/* file_handle */		0,
	/* child_stdio */		0,
};
