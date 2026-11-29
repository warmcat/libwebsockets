/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2020 Andy Green <andy@warmcat.com>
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
 * Everything here is _ because the caller needs to hold the context lock in
 * order to access the context's routing table safely: netlink changes it
 * holding that, and lws_routing_table_foreach() walks it holding it.
 */

#include <private-lib-core.h>

#if defined(_DEBUG)



void
_lws_routing_entry_dump(struct lws_context *cx, lws_route_t *rou)
{
	char sa[48], fin[192], *end = &fin[sizeof(fin)];
	char *it = fin;
	int n;

	fin[0] = '\0';

	if (rou->dest.sa4.sin_family) {
		lws_sa46_write_numeric_address(&rou->dest, sa, sizeof(sa));
		n = lws_snprintf(it, lws_ptr_diff_size_t(end, it),
				  "dst: %s/%d, ", sa, rou->dest_len);
		it = it + n;
	}

	if (rou->src.sa4.sin_family) {
		lws_sa46_write_numeric_address(&rou->src, sa, sizeof(sa));
		n = lws_snprintf(it, lws_ptr_diff_size_t(end, it),
				  "src: %s/%d, ", sa, rou->src_len);
		it = it + n;
	}

	if (rou->gateway.sa4.sin_family) {
		lws_sa46_write_numeric_address(&rou->gateway, sa, sizeof(sa));
		n = lws_snprintf(it, lws_ptr_diff_size_t(end, it),
				  "gw: %s, ", sa);
		it = it + n;
	}

	lwsl_cx_info(cx, " %s ifidx: %d, pri: %d, proto: %d, table: %u\n",
		  fin, rou->if_idx, rou->priority, rou->proto,
		  (unsigned int)rou->table);
}

void
_lws_routing_table_dump(struct lws_context *cx)
{
	lwsl_cx_info(cx, "\n");
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&cx->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		_lws_routing_entry_dump(cx, rou);
	} lws_end_foreach_dll(d);
}
#endif

/*
 * We will provide a "fingerprint ordinal" as the route uidx that is unique in
 * the routing table.  Wsi that connect mark themselves with the uidx of the
 * route they are estimated to be using.
 *
 * This lets us detect things like gw changes, eg when switching from wlan to
 * lte there may still be a valid gateway route, but all existing tcp
 * connections previously using the wlan gateway will be broken, since their
 * connections are from its gateway to the peer.
 *
 * So when we take down a route, we take care to look for any wsi that was
 * estimated to be using that route, eg, for gateway, and close those wsi.
 *
 * It's OK if the route uidx wraps, we explicitly confirm nobody else is using
 * the uidx before assigning one to a new route.
 *
 * We won't use uidx 0, so it can be understood to mean the uidx was never set.
 */

lws_route_uidx_t
_lws_route_get_uidx(struct lws_context *cx)
{
	lws_route_uidx_t ou;

	if (!cx->route_uidx)
		cx->route_uidx++;

	ou = cx->route_uidx;

	do {
		uint8_t again = 0;

		/* Anybody in the table already uses the pt's next uidx? */

		lws_start_foreach_dll(struct lws_dll2 *, d,
				      lws_dll2_get_head(&cx->routing_table)) {
			lws_route_t *rou = lws_container_of(d, lws_route_t, list);

			if (rou->uidx == cx->route_uidx) {
				/* if so, bump and restart the check */
				cx->route_uidx++;
				if (!cx->route_uidx)
					cx->route_uidx++;
				if (cx->route_uidx == ou) {
					assert(0); /* we have filled up the 8-bit uidx space? */
					return 0;
				}
				again = 1;
				break;
			}
		} lws_end_foreach_dll(d);

		if (!again)
			return cx->route_uidx++;
	} while (1);
}

/*
 * With LRR_MATCH_GW, a route has to have the same gateway as robj, or like it,
 * none.  Without it, robj having none matches any.
 */

static int
lws_route_gw_matches(const lws_route_t *robj, const lws_route_t *rou, int flags)
{
	if (!robj->gateway.sa4.sin_family)
		return !(flags & LRR_MATCH_GW) || !rou->gateway.sa4.sin_family;

	return !lws_sa46_compare_ads(&robj->gateway, &rou->gateway);
}

static int
lws_route_matches(const lws_route_t *robj, const lws_route_t *rou, int flags)
{
	return (!(flags & LRR_MATCH_SRC) ||
		!lws_sa46_compare_ads(&robj->src, &rou->src)) &&
	       (!(flags & LRR_MATCH_DST) ||
		!lws_sa46_compare_ads(&robj->dest, &rou->dest)) &&
	       ((flags & LRR_IGNORE_GW) ||
		lws_route_gw_matches(robj, rou, flags)) &&
	       ((flags & LRR_MATCH_DST_LEN) ?
			robj->dest_len == rou->dest_len :
			robj->dest_len <= rou->dest_len) &&
	       (!(flags & LRR_MATCH_TABLE) || robj->table == rou->table) &&
	       ((flags & LRR_IGNORE_IF) || robj->if_idx == rou->if_idx) &&
	       ((flags & LRR_IGNORE_PRI) || robj->priority == rou->priority);
}

/*
 * The table already holds robj exactly, eg, the kernel told us about it again
 * when a DHCP lease was renewed?  Then there is nothing to change, and the wsi
 * using it can keep on.
 */

lws_route_t *
_lws_route_find_same(struct lws_context_per_thread *pt, const lws_route_t *robj)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&pt->context->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		if (lws_route_matches(robj, rou, LRR_SAME_ROUTE) &&
		    /* the same source, or like robj, none */
		    (robj->src.sa4.sin_family ?
			!lws_sa46_compare_ads(&robj->src, &rou->src) :
			!rou->src.sa4.sin_family))
			return rou;
	} lws_end_foreach_dll(d);

	return NULL;
}

lws_route_t *
_lws_route_remove(struct lws_context_per_thread *pt, lws_route_t *robj, int flags)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			      lws_dll2_get_head(&pt->context->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		if (lws_route_matches(robj, rou, flags)) {
			lwsl_cx_info(pt->context, "deleting route");
			/*
			 * wsi are tagged with the uidx of the *stored* route
			 * they were estimated to use.  robj is only the
			 * caller's search pattern, it is memset to zero by its
			 * producers and its uidx is always 0, which
			 * _lws_route_pt_close_route_users() takes as "nothing
			 * to do"... so we must pass the matched route's uidx.
			 */
			_lws_route_cull(pt->context, rou->uidx);
			lws_dll2_remove(&rou->list);
			lws_free(rou);
		}

	} lws_end_foreach_dll_safe(d, d1);

	return NULL;
}

void
_lws_route_table_empty(struct lws_context_per_thread *pt)
{

	if (!pt->context)
		return;

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&pt->context->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		lws_dll2_remove(&rou->list);
		lws_free(rou);

	} lws_end_foreach_dll_safe(d, d1);
}

void
_lws_route_table_ifdown(struct lws_context_per_thread *pt, int idx)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&pt->context->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		if (rou->if_idx == idx) {
			/*
			 * Same as _lws_route_remove()... anything that was
			 * estimated to be routed via this must be closed
			 * before we lose the uidx that identifies it
			 */
			_lws_route_cull(pt->context, rou->uidx);
			lws_dll2_remove(&rou->list);
			lws_free(rou);
		}

	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * Is a default route usable for reaching this dest?  gw is its gateway, or
 * for one with no gateway on a point-to-point link, the unspecified address
 * of its family it has as its dest.
 *
 *  dest    gw
 *   4       4     OK
 *   4       6     OK with ::ffff:x:x (v4 dest promoted for v6-only egress)
 *   6n      6n    OK (native v6 dest via native v6 gateway)
 *   6m      6m    OK (v4-mapped dest via v4-mapped gateway, ie, an
 *                   IPv6-only build on a dual-stack host routing v4
 *                   results through the v4 table using v4-mapped form)
 *   6n      6m     no (native v6 cannot egress via a v4 gateway)
 *   6m      6n     no (v4-mapped dests route via the v4 table)
 *   6       4     not supported directly
 */
static int
lws_route_gw_usable(const lws_sockaddr46 *dest, const lws_sockaddr46 *gw)
{
	if (dest->sa4.sin_family == AF_INET)
		return gw->sa4.sin_family == AF_INET ||
		       gw->sa4.sin_family == AF_INET6;

	if (dest->sa4.sin_family == AF_INET6 && gw->sa4.sin_family == AF_INET6)
		return !lws_sa46_is_ipv4_mapped(dest) ==
		       !lws_sa46_is_ipv4_mapped(gw);

	return 0;
}

/*
 * Can the routing table be taken as the whole story, so that a destination
 * with no route in it really has no way out?
 *
 * Netlink delivers the existing routes asynchronously after the context is
 * created, over as many reads as it takes, eg, the ipv4 routes before the
 * ipv6 ones.  Until the kernel has said the dump of them is done, the table
 * can hold some of them and not others, and judging by it would discard
 * destinations that are perfectly reachable.
 */

int
_lws_route_table_usable(struct lws_context *cx)
{
	if (cx->netlink && !cx->nl_initial_done)
		return 0;

	return !!lws_dll2_count(&cx->routing_table);
}

/*
 * Do we know for sure there is no route out at all, eg, an interface is
 * associated but has no address yet?  Not while netlink may still be
 * delivering the existing routes.
 */

int
_lws_route_table_known_empty(struct lws_context *cx)
{
	if (cx->netlink && !cx->nl_initial_done)
		return 0;

	return !lws_dll2_count(&cx->routing_table);
}

/*
 * A gateway of the dest's own family beats one it can only reach promoted,
 * a v4 dest through a v6 gateway, whatever their priorities: the promotion
 * is only for hosts whose egress is v6 alone.  On a dual-stack host, the v4
 * and v6 default routes often have the same priority, and the first one in
 * the table would win: if netlink told us about the v6 one first, eg, as a
 * host boots and its RA arrives before its DHCP lease, every v4-only name
 * would be dropped for having no v6 source to go with it.
 */

static int
lws_route_is_v4(const lws_sockaddr46 *sa46)
{
	return sa46->sa4.sin_family == AF_INET || lws_sa46_is_ipv4_mapped(sa46);
}

static int
lws_route_gw_rank(const lws_sockaddr46 *dest, const lws_sockaddr46 *gw)
{
	return dest->sa4.sin_family == gw->sa4.sin_family ? 0 : 1;
}

lws_route_t *
_lws_route_est_outgoing(struct lws_context_per_thread *pt,
		        const lws_sockaddr46 *dest)
{
	int best_len = -1, best_rank = 2, best_priority = INT_MAX, len, rank;
	const lws_sockaddr46 *egress;
	lws_route_t *best = NULL;

	if (!dest->sa4.sin_family) {
		lwsl_cx_notice(pt->context, "dest has 0 AF");
		/* leave it alone */
		return NULL;
	}

	/*
	 * Given the dest address and the current routing table, select the
	 * route we think it would go out on, the way the kernel does: the
	 * most specific route dest is on wins, so a network route like
	 * 192.168.0.0/24 when dest is 192.168.0.1 beats any default route,
	 * and a /24 beats a /16.  Between default routes, one of dest's own
	 * family wins (see lws_route_gw_rank()), then the better priority.
	 */

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&pt->context->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		if (rou->dest.sa4.sin_family && rou->dest_len) {
			/*
			 * A network route: dest has to be on it, and of its
			 * family.  lws_sa46_on_net() compares v4 as v4-mapped,
			 * so without that, a v6 split tunnel route like
			 * "::/1 dev wg0" would take in every v4 dest.
			 */
			if (lws_route_is_v4(dest) != lws_route_is_v4(&rou->dest) ||
			    lws_sa46_on_net(dest, &rou->dest, rou->dest_len))
				continue;

			len = rou->dest_len;
			rank = 0;
		} else {
			/*
			 * A default route, either via a gateway, or with none
			 * on a point-to-point link, eg, "::/0 dev wg0", where
			 * netlink gave it the unspecified address of its
			 * family as its dest.  Either says which family it
			 * can carry.
			 */
			egress = rou->gateway.sa4.sin_family ? &rou->gateway :
							       &rou->dest;

			lwsl_cx_debug(pt->context, "dest af %d, rou egress "
				      "af %d, pri %d", dest->sa4.sin_family,
				      egress->sa4.sin_family, rou->priority);

			if (!egress->sa4.sin_family ||
			    !lws_route_gw_usable(dest, egress))
				continue;

			len = 0;
			rank = lws_route_gw_rank(dest, egress);
		}

		if (len > best_len ||
		    (len == best_len && (rank < best_rank ||
		     (rank == best_rank && rou->priority < best_priority)))) {
			best_len = len;
			best_rank = rank;
			best_priority = rou->priority;
			best = rou;
		}

	} lws_end_foreach_dll(d);

	lwsl_cx_info(pt->context, "returning %p", best);

	return best;
}

/*
 * Determine if the source still exists
 */

lws_route_t *
_lws_route_find_source(struct lws_context_per_thread *pt,
		       const lws_sockaddr46 *src)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&pt->context->routing_table)) {
		lws_route_t *rou = lws_container_of(d, lws_route_t, list);

		// _lws_routing_entry_dump(rou);

		if (rou->src.sa4.sin_family &&
		    !lws_sa46_compare_ads(src, &rou->src))
			/*
			 * Source route still exists
			 */
			return rou;

	} lws_end_foreach_dll(d);

	return NULL;
}

int
_lws_route_check_wsi(struct lws *wsi)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	/* a datagram's last source is not who the socket talks to */
	const lws_sockaddr46 *dest = lws_io_peer_route_dest(wsi);
	char buf[72];

	if (!dest ||
#if defined(LWS_WITH_UNIX_SOCK)
	     wsi->io->unix_skt ||
#endif
	    wsi->io->desc.sockfd == LWS_SOCK_INVALID)
		/* not a socket, cannot judge by route, or no fixed peer,
		 * leave it alone */
		return 0; /* OK */

	/* the route to the peer is still workable? */

	if (!_lws_route_est_outgoing(pt, dest)) {
		/* no way to talk to the peer */
		lwsl_wsi_notice(wsi, "dest route gone");
		return 1;
	}

	/* the source address is still workable? */

	lws_sa46_write_numeric_address(&wsi->io->sa46_local,
				       buf, sizeof(buf));
	//lwsl_notice("%s: %s sa46_local %s fam %d\n", __func__, wsi->lc.gutag,
	//		buf, wsi->io->sa46_local.sa4.sin_family);

	if (wsi->io->sa46_local.sa4.sin_family &&
	    !_lws_route_find_source(pt, &wsi->io->sa46_local)) {

		lws_sa46_write_numeric_address(&wsi->io->sa46_local,
					       buf, sizeof(buf));
		lwsl_wsi_notice(wsi, "source %s gone", buf);

		return 1;
	}

	lwsl_wsi_debug(wsi, "source + dest OK");

	return 0;
}

int
_lws_route_pt_close_unroutable(struct lws_context_per_thread *pt)
{
	struct lws *wsi;
	unsigned int n;

	if (!pt->context->nl_initial_done
#if defined(LWS_WITH_SYS_STATE)
		       	||
	    pt->context->mgr_system.state < LWS_SYSTATE_IFACE_COLDPLUG
#endif
	)
		return 0;

	lwsl_cx_debug(pt->context, "in");
#if defined(_DEBUG)
	_lws_routing_table_dump(pt->context);
#endif

	for (n = 0; n < pt->fds_count; n++) {
		wsi = wsi_from_fd_tsi(pt->context, (int)pt->tid,
				      pt->fds[n].fd);
		if (!wsi)
			continue;

		if (_lws_route_check_wsi(wsi)) {
			lwsl_wsi_info(wsi, "culling wsi");
			lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
		}
	}

	return 0;
}

int
_lws_route_pt_close_route_users(struct lws_context_per_thread *pt,
				lws_route_uidx_t uidx)
{
	struct lws *wsi;
	unsigned int n;

	if (!uidx)
		return 0;

	lwsl_cx_info(pt->context, "closing users of route %d", uidx);

	for (n = 0; n < pt->fds_count; n++) {
		wsi = wsi_from_fd_tsi(pt->context, (int)pt->tid,
				      pt->fds[n].fd);
		if (!wsi)
			continue;

		if (wsi->io->desc.sockfd != LWS_SOCK_INVALID &&
#if defined(LWS_WITH_UNIX_SOCK)
		    !wsi->io->unix_skt &&
#endif
		    lws_io_peer_route_dest(wsi) &&
		    wsi->io->peer_route_uidx == uidx) {
			lwsl_wsi_notice(wsi, "culling wsi");
			lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
		}
	}

	return 0;
}

/*
 * Only a wsi's own thread may close it, and each pt's fds are only for its own
 * thread to look through, so each pt culls its own wsi.
 */

static void
_lws_route_cull_pt(struct lws_context_per_thread *pt, lws_route_uidx_t uidx)
{
	lws_pt_lock(pt, __func__); /* -------------------------------- pt { */
	if (uidx)
		_lws_route_pt_close_route_users(pt, uidx);
	else
		_lws_route_pt_close_unroutable(pt);
	lws_pt_unlock(pt); /* ---------------------------------------- } pt */
}

#if LWS_MAX_SMP > 1
/* on the pt's own thread, under the context lock */

static void
_lws_route_cull_handoff_cb(struct lws_context_per_thread *pt, struct lws *wsi,
			   void *buf, size_t len)
{
	lws_route_uidx_t uidx;

	(void)wsi;

	if (len != sizeof(uidx))
		return;

	memcpy(&uidx, buf, sizeof(uidx));
	_lws_route_cull_pt(pt, uidx);
}
#endif

/*
 * Close the wsi using the route uidx, or with uidx 0, every wsi that can't be
 * routed any more, on every pt.  The table is the context's, so this is
 * called holding the context lock, which the other pts' threads also hold
 * when they do it, a little later.
 */

void
_lws_route_cull(struct lws_context *cx, lws_route_uidx_t uidx)
{
	int n, me = lws_pthread_self_to_tsi(cx);

	lws_context_assert_lock_held(cx);

	for (n = 0; n < cx->count_threads; n++) {
#if LWS_MAX_SMP > 1
		if (n != me) {
			if (lws_pt_handoff(&cx->pt[n], NULL, NULL,
					   _lws_route_cull_handoff_cb, NULL,
					   &uidx, sizeof(uidx)))
				lwsl_cx_warn(cx, "unable to cull pt %d", n);
			continue;
		}
#else
		(void)me;
#endif
		_lws_route_cull_pt(&cx->pt[n], uidx);
	}
}

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_ROUTING)
struct lws_dll2_owner *
lws_routing_table_get(struct lws_context *cx)
{
return &cx->routing_table;
}

/* netlink changes the table holding the context lock */

int
lws_routing_table_foreach(struct lws_context *cx, void *user,
			  lws_routing_table_foreach_cb_t cb)
{
	int r = 0;

	lws_context_lock(cx, __func__); /* ------------------------- cx { */
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&cx->routing_table)) {
		if (cb(lws_container_of(d, lws_route_t, list), user)) {
			r = 1;
			break;
		}
	} lws_end_foreach_dll(d);
	lws_context_unlock(cx); /* --------------------------------- } cx */

	return r;
}
#endif
