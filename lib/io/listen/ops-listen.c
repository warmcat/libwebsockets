/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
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
 */

/* accept4() lives behind _GNU_SOURCE on glibc, and must be set before the
 * first system header is pulled in */
#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <private-lib-core.h>

/*
 * A vhost asked for any free port starts again with another this many times,
 * when the port its first af's bind chose isn't free in a later af
 */
#define LWS_VHOST_ANY_PORT_TRIES	8

/*
 * How long one POLLIN on a listen socket may go on accepting from its
 * backlog.  Accepting is cheap, but adopting may not be: a tls server makes
 * its first handshake step as it adopts, signing for it, which is ~1.5s on
 * a slow cpu.  Taking the whole backlog then holds the loop for all of
 * them, while the connections already adopted wait unread and their
 * deadlines run.  Past this, the rest of the backlog waits for the next
 * pass, the listen socket still being readable; ordinary accepts take a
 * few us, so a burst of them still goes in one pass.
 */
#define LWS_LISTEN_ACCEPT_BUDGET_US	(20 * LWS_US_PER_MS)

/*
 * The back-off after an accept() failed for want of fds is over.  The
 * listener must not simply listen again: the tls restriction or the fds table
 * pause may have closed meanwhile, finding its POLLIN already off.  Readable
 * while every accept is declined, it would spin the loop until that pause
 * next changes.  So it takes the pausers' decision; if it stays paused now,
 * lifting the pause reopens it with the rest.
 */
static void
lws_accept_pause_cb(lws_sorted_usec_list_t *sul)
{
	struct lws *wsi = lws_container_of(sul, struct lws, sul_validity);
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	lws_pt_lock(pt, __func__);
	if (__lws_accept_listener_arm(wsi))
		lwsl_wsi_info(wsi, "fail");
	lws_pt_unlock(pt);
}

#if LWS_MAX_SMP > 1
/*
 * An accepted connection goes on the least busy pt.  When that isn't the
 * listener's, the listener hands the fd to that pt's thread, which adopts it:
 * a wsi is set up, like it is serviced, by its own thread, without locks.
 * The handoff is about the vhost, so it is dropped, closing the fd, if the
 * vhost starts to be destroyed before the adoption.
 */

struct lws_accept_handoff {
	struct lws_vhost	*vh;
	lws_sockfd_type		fd;
	int			opts;
};

static void
lws_accept_handoff_cb(struct lws_context_per_thread *pt, struct lws *wsi,
		      void *buf, size_t len)
{
	struct lws_accept_handoff *ah = (struct lws_accept_handoff *)buf;
	lws_sock_file_fd_type fd;

	(void)pt;
	(void)wsi;
	(void)len;

	/* we are on the pt's thread now, so the new wsi is made on it */
	fd.sockfd = ah->fd;
	if (!lws_adopt_descriptor_vhost(ah->vh, (lws_adoption_type)ah->opts, fd,
					ah->vh->listen_accept_protocol, NULL))
		/* it closed the fd */
		lwsl_vhost_info(ah->vh, "adopt failed");
}

static void
lws_accept_handoff_drop(struct lws_context_per_thread *pt, struct lws *wsi,
			void *buf, size_t len)
{
	struct lws_accept_handoff *ah = (struct lws_accept_handoff *)buf;

	(void)pt;
	(void)wsi;
	(void)len;

	compatible_close(ah->fd);
}

/*
 * 1 if another pt's thread is going to adopt it, or it was closed since the
 * vhost is going, else 0 to adopt it here
 */

static int
lws_accept_handoff(struct lws *wsi, lws_sockfd_type accept_fd, int opts)
{
	struct lws_context *cx = wsi->a.context;
	struct lws_accept_handoff ah;
	int tsi, r = 1;

	/* on a tie, ours: then each pt's listener keeps what it accepts */
	tsi = lws_get_idlest_tsi(cx, wsi->tsi);
	if (tsi < 0 || tsi == wsi->tsi)
		return 0;

	ah.vh	= wsi->a.vhost;
	ah.fd	= accept_fd;
	ah.opts	= opts;

	/*
	 * Another thread destroying the vhost marks it, then purges its
	 * handoffs, under the context lock.  Unless we look and queue under it
	 * too, we can queue after the purge, and the adoption is done on the
	 * vhost after it is freed.  Our listener keeps it until then.
	 */
	lws_context_lock(cx, __func__); /* ----------------------- context { */
	if (ah.vh->being_destroyed)
		compatible_close(accept_fd);
	else
		r = !lws_pt_handoff(&cx->pt[tsi], NULL, ah.vh,
				    lws_accept_handoff_cb,
				    lws_accept_handoff_drop, &ah, sizeof(ah));
	lws_context_unlock(cx); /* ------------------------------- } context */

	return r;
}
#endif

static lws_handling_result_t
rops_handle_POLLIN_listen(struct lws_context_per_thread *pt, struct lws *wsi,
			  struct lws_pollfd *pollfd)
{
	struct lws_context *context = wsi->a.context;
	struct lws_filter_network_conn_args filt;
	lws_usec_t listen_start = lws_now_usecs();
	lws_sock_file_fd_type fd;

	memset(&filt, 0, sizeof(filt));

	/* if our vhost is going down, ignore it */

	if (wsi->a.vhost->being_destroyed)
		return LWS_HPI_RET_HANDLED;

	/* pollin means a client has connected to us then
	 *
	 * pollout is a hack on esp32 for background accepts signalling
	 * they completed
	 */

	do {
		struct lws *cwsi;
		int opts = LWS_ADOPT_SOCKET | LWS_ADOPT_ALLOW_SSL;

		if (!(pollfd->revents & (LWS_POLLIN | LWS_POLLOUT)) ||
		    !(pollfd->events & LWS_POLLIN))
			break;

#if defined(LWS_WITH_TLS)
		/*
		 * can we really accept it, with regards to SSL limit?
		 * another vhost may also have had POLLIN on his
		 * listener this round and used it up already
		 */
		if (wsi->a.vhost->tls.use_ssl &&
		    lws_tls_restrict_reached(context)) {
			/*
			 * no... leave it in the backlog.  He must not stay
			 * readable meanwhile, or the loop spins on him: take
			 * the pausers' decision, which has him back when we
			 * are below the restriction again
			 */
			lws_pt_lock(pt, __func__);
			__lws_accept_listener_arm(wsi);
			lws_pt_unlock(pt);
			break;
		}
#endif
		/* listen socket got an unencrypted connection... */

		filt.clilen = sizeof(filt.cli_addr);

		/*
		 * We cannot identify the peer who is in the listen
		 * socket connect queue before we accept it; even if
		 * we could, not accepting it due to PEER_LIMITS would
		 * block the connect queue for other legit peers.
		 */

#if defined(LWS_WITH_LATENCY)
		lws_usec_t _acc_start = lws_now_usecs();
#endif

#if defined(LWS_HAVE_ACCEPT4)
		/*
		 * Take the accepted fd already CLOEXEC... otherwise a spawn
		 * racing on another pt between here and the fcntl() done in
		 * lws_plat_set_socket_options() below inherits the accepted
		 * connection
		 */

		filt.accept_fd = accept4((int)pollfd->fd,
					 (struct sockaddr *)&filt.cli_addr,
					 &filt.clilen, SOCK_CLOEXEC);

		if (filt.accept_fd == LWS_SOCK_INVALID && LWS_ERRNO == ENOSYS) {

			/*
			 * libc knows about it, but the kernel we ended up
			 * running on does not... fall back to the racy way
			 */

			filt.clilen = sizeof(filt.cli_addr);
			filt.accept_fd = accept((int)pollfd->fd,
					(struct sockaddr *)&filt.cli_addr,
					&filt.clilen);
		}
#else
		filt.accept_fd = accept((int)pollfd->fd,
					(struct sockaddr *)&filt.cli_addr,
					&filt.clilen);
#endif

#if defined(LWS_WITH_LATENCY)
		{
			unsigned int ms = (unsigned int)((lws_now_usecs() - _acc_start) / 1000);
			if (ms > 2)
				lws_latency_note(pt, _acc_start, 2000, "accept:%dms", ms);
		}
#endif
		if (filt.accept_fd == LWS_SOCK_INVALID) {
			int m = LWS_ERRNO;

			if (m == LWS_EAGAIN ||
			    m == LWS_EWOULDBLOCK) {
				break;
			}
			lwsl_err("accept: errno %d\n", m);

			if (
#if defined(WSAEMFILE)
			    m == WSAEMFILE ||
#endif
#if defined(EMFILE)
			    m == EMFILE ||
#endif
#if defined(ENFILE)
			    m == ENFILE ||
#endif
			    0) {
				if (lws_io_want_read(wsi, 0))
					lwsl_wsi_info(wsi, "failed disable POLLIN");

				/*
				 * must be scheduled on the listener's own tsi:
				 * the cb does lws_change_pollfd() on this
				 * wsi, ie, mutates pt[wsi->tsi]->fds
				 */
				lws_sul_schedule(context, wsi->tsi,
						 &wsi->sul_validity,
						 lws_accept_pause_cb,
						 100 * LWS_US_PER_MS);
				break;
			}

			return LWS_HPI_RET_HANDLED;
		}

		if (context->being_destroyed) {
			compatible_close(filt.accept_fd);

			return LWS_HPI_RET_PLEASE_CLOSE_ME;
		}

		lws_plat_set_socket_options(wsi->a.vhost, filt.accept_fd, 0);

#if defined(LWS_WITH_IPV6)
		lwsl_debug("accepted new conn port %u on fd=%d\n",
			((filt.cli_addr.ss_family == AF_INET6) ?
			ntohs(((struct sockaddr_in6 *) &filt.cli_addr)->sin6_port) :
			ntohs(((struct sockaddr_in *) &filt.cli_addr)->sin_port)),
			filt.accept_fd);
#else
		{
		struct sockaddr_in sain;

		memcpy(&sain, &filt.cli_addr, sizeof(sain));
		lwsl_debug("accepted new conn port %u on fd=%d\n",
			   ntohs(sain.sin_port),
			   filt.accept_fd);
		}
#endif

		/*
		 * look at who we connected to and give user code a
		 * chance to reject based on client IP.  There's no
		 * protocol selected yet so we issue this to
		 * protocols[0]
		 */
		if ((wsi->a.vhost->protocols[0].callback)(wsi,
				LWS_CALLBACK_FILTER_NETWORK_CONNECTION,
				(void *)&filt,
				(void *)(lws_intptr_t)filt.accept_fd, 0)) {
			lwsl_debug("Callback denied net connection\n");
			compatible_close(filt.accept_fd);
			return LWS_HPI_RET_HANDLED;
		}

		if (!(wsi->a.vhost->options &
			LWS_SERVER_OPTION_ADOPT_APPLY_LISTEN_ACCEPT_CONFIG))
			opts |= LWS_ADOPT_HTTP;

#if defined(LWS_WITH_TLS)
		if (!wsi->a.vhost->tls.use_ssl)
#endif
			opts &= ~LWS_ADOPT_ALLOW_SSL;

#if defined(LWS_WITH_LATENCY)
		lws_usec_t _adopt_start = lws_now_usecs();
#endif

#if LWS_MAX_SMP > 1
		if (lws_accept_handoff(wsi, filt.accept_fd, opts))
			continue;
#endif

		fd.sockfd = filt.accept_fd;
		cwsi = lws_adopt_descriptor_vhost(wsi->a.vhost, (lws_adoption_type)opts, fd,
				wsi->a.vhost->listen_accept_protocol, NULL);

#if defined(LWS_WITH_LATENCY)
		{
			unsigned int ms = (unsigned int)((lws_now_usecs() - _adopt_start) / 1000);
			if (ms > 2)
				lws_latency_note(pt, _adopt_start, 2000, "adopt:%dms", ms);
		}
#endif
		if (!cwsi) {
			lwsl_info("%s: vh %s: adopt failed\n", __func__,
					wsi->a.vhost->name);

			/* already closed cleanly as necessary */
			return LWS_HPI_RET_WSI_ALREADY_DIED;
		}
/*
		if (lws_server_socket_service_ssl(cwsi, accept_fd, 1)) {
			lws_close_free_wsi(cwsi, LWS_CLOSE_STATUS_NOSTATUS,
					   "listen svc fail");
			return LWS_HPI_RET_WSI_ALREADY_DIED;
		}

		lwsl_info("%s: new %s: wsistate 0x%lx, role_ops %s\n",
			    __func__, lws_wsi_tag(cwsi), (unsigned long)cwsi->wsistate,
			    cwsi->role_ops->name);
*/

	} while (pt->fds_count < context->fd_limit_per_thread - 1 &&
		 lws_now_usecs() - listen_start < LWS_LISTEN_ACCEPT_BUDGET_US &&
		 wsi->io->position_in_fds_table != LWS_NO_FDS_POS &&
		 lws_poll_listen_fd(&pt->fds[wsi->io->position_in_fds_table]) > 0);

#if defined(LWS_WITH_LATENCY)
	{
		unsigned int ms = (unsigned int)((lws_now_usecs() - listen_start) / 1000);
		if (ms > 2)
			lws_latency_note(pt, listen_start, 2000, "listen:%dms", ms);
	}
#endif

	return LWS_HPI_RET_HANDLED;
}

lws_handling_result_t
rops_handle_POLLOUT_listen(struct lws *wsi)
{
	return LWS_HP_RET_USER_SERVICE;
}

static const lws_rops_t rops_table_listen[] = {
	/*  1 */ { .handle_POLLIN	  = rops_handle_POLLIN_listen },
	/*  2 */ { .handle_POLLOUT	  = rops_handle_POLLOUT_listen },
};

const struct lws_role_ops role_ops_listen = {
	/* role name */			"listen",
	/* alpn id */			NULL,

	/* rops_table */		rops_table_listen,
	/* rops_idx */			{
	  /* LWS_ROPS_check_upgrades */
	  /* LWS_ROPS_pt_init_destroy */		0x00, 0x00,
	  /* LWS_ROPS_init_vhost */
	  /* LWS_ROPS_destroy_vhost */			0x00, 0x00,
	  /* LWS_ROPS_service_flag_pending */
	  /* LWS_ROPS_handle_POLLIN */			0x00, 0x01,
	  /* LWS_ROPS_handle_POLLOUT */
	  /* LWS_ROPS_perform_user_POLLOUT */		0x02, 0x00,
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

/*
 * The vhost's listen sockets: created, bound, optioned and adopted with the
 * listen role.  IO's, moved here from the http server role, whose business
 * is what arrives on them.
 */

#if !defined(SOL_TCP) && defined(IPPROTO_TCP)
#define SOL_TCP IPPROTO_TCP
#endif

struct vh_sock_args {
	const struct lws_context_creation_info	*info;
	struct lws_vhost			*vhost;
	int					af;
};


static int
check_extant(struct lws_dll2 *d, void *user)
{
	struct lws *wsi = lws_container_of(d, struct lws, listen_list);
	struct vh_sock_args *a = (struct vh_sock_args *)user;

	if (!lws_vhost_compare_listen(wsi->a.vhost, a->vhost))
		return 0;

	if (wsi->io->af != a ->af)
		return 0;

	if (a->info && a->info->vh_listen_sockfd &&
	    wsi->io->desc.sockfd != a->info->vh_listen_sockfd)
		return 0;

	lwsl_notice(" using listen skt from vhost %s\n", wsi->a.vhost->name);

	return 1;
}

#if defined(LWS_ROLE_QUIC)
static int
check_extant_quic(struct lws_dll2 *d, void *user)
{
        struct lws *wsi = lws_container_of(d, struct lws, listen_list);
        struct vh_sock_args *a = (struct vh_sock_args *)user;

        if (!lws_vhost_compare_listen(wsi->a.vhost, a->vhost))
                return 0;

        if (strcmp(wsi->role_ops->name, "quic"))
                return 0;

        return 1;
}

/*
 * What the vhosts listening where .vhost does have for each af, ipv4 then
 * ipv6: the address their tcp listener is bound to, and if there is a quic
 * listener
 */

struct lws_quic_survey {
	struct lws_vhost	*vhost;
	lws_sockaddr46		tcp[2];
	uint8_t			quic[2];
	int			tsi; /* of a quic listener, -1 if none */
};

static int
lws_quic_survey_cb(struct lws_dll2 *d, void *user)
{
	struct lws *wsi = lws_container_of(d, struct lws, listen_list);
	struct lws_quic_survey *s = (struct lws_quic_survey *)user;
#if !defined(LWS_PLAT_OPTEE)
	socklen_t len = sizeof(lws_sockaddr46);
	int i;
#endif

	if (!lws_vhost_compare_listen(wsi->a.vhost, s->vhost))
		return 0;

	if (!strcmp(wsi->role_ops->name, "quic")) {
		if (wsi->io->udp) {
			s->quic[wsi->io->udp->sa46.sa4.sin_family ==
								AF_INET6] = 1;
			s->tsi = wsi->tsi;
		}

		return 0;
	}

#if !defined(LWS_PLAT_OPTEE)
	i = wsi->io->af == AF_INET6;
	if (wsi->role_ops != &role_ops_listen ||
	    (!i && wsi->io->af != AF_INET) || s->tcp[i].sa4.sin_family)
		return 0;

	/* with several service threads, each has one, at the same address */

	if (getsockname(wsi->io->desc.sockfd, sa46_sockaddr(&s->tcp[i]), &len))
		memset(&s->tcp[i], 0, sizeof(s->tcp[i]));
#endif

	return 0;
}

/*
 * The quic listeners of a vhost whose iface is a name: one beside each tcp
 * listener the vhost has, bound to the same address of the iface.  That is
 * where a client comes that was told about h3 by what the tcp one served.
 * The name is no address to give the udp socket: looked up, it is a dns name.
 *
 * An af that waits for the iface to have an address has no tcp listener yet,
 * and gets both when we are called again for it.
 *
 * Both go on one service thread, see _lws_vhost_init_server().
 *
 * Returns nonzero if one couldn't be made.
 */

static int
lws_vhost_quic_listen_iface(struct lws_vhost *vhost, const char *dev)
{
	struct lws_quic_survey s;
	int i, fail = 0;

	memset(&s, 0, sizeof(s));
	s.vhost = vhost;
	s.tsi = -1;

	/*
	 * Its own listeners, since a vhost being created is not on the
	 * context's list yet, and those of the vhosts it shares them with
	 */
	lws_dll2_foreach_safe(&vhost->listen_wsi, &s, lws_quic_survey_cb);
	lws_vhost_foreach_listen_wsi(vhost->context, &s, lws_quic_survey_cb);

	for (i = 1; i >= 0; i--) {
		struct lws *q;

		if (!s.tcp[i].sa4.sin_family || s.quic[i])
			continue;

		q = lws_create_adopt_udp_sa46(vhost, &s.tcp[i], LWS_CAUDP_BIND,
					      "quic", dev, NULL, s.tsi, NULL,
					      NULL, "quic_listen");
		if (q)
			s.tsi = q->tsi;
		else
			fail = 1;
	}

	return fail;
}
#endif

/*
 * Put a vhost that can't listen on its iface yet on the context's list of
 * them, which the platform's periodic check tries to listen again for
 */

static void
lws_vhost_listen_defer(struct lws_vhost *vh)
{
	if (!lws_dll2_is_detached(&vh->no_listener_vlist))
		return;

	lwsl_debug("deferred iface: adding vh %s\n", vh->name);
	lws_dll2_add_head(&vh->no_listener_vlist,
			  &vh->context->no_listener_vhost_owner);
}

/*
 * A vhost's listen socket for one pt: its wsi is made, and put in the pt's
 * fds, on the pt's own thread
 */

struct lws_listen_handoff {
	struct lws_vhost	*vh;
	lws_sockfd_type		sockfd;
	int			af;
	int			port;
};

/* the context lock is held, on pt's thread or before it services */

static int
lws_vhost_listen_wsi(struct lws_context_per_thread *pt,
		     const struct lws_listen_handoff *lh)
{
	struct lws_context *cx = pt->context;
	struct lws_vhost *vh = lh->vh;
	struct lws *wsi;

	lws_context_assert_lock_held(cx);

	wsi = __lws_wsi_create_with_role(cx, (int)pt->tid, &role_ops_listen,
					 NULL);
	if (!wsi) {
		lwsl_err("Out of mem\n");
		return 1;
	}

	wsi->io->af = (uint8_t)lh->af;
#ifdef LWS_WITH_UNIX_SOCK
	if (LWS_UNIX_SOCK_ENABLED(vh))
		wsi->io->unix_skt = 1;
#endif
	wsi->io->desc.sockfd = lh->sockfd;
	wsi->a.protocol = vh->protocols;
	lws_vhost_bind_wsi(vh, wsi);
	wsi->io->listener = 1;

	if (cx->event_loop_ops->init_vhost_listen_wsi)
		cx->event_loop_ops->init_vhost_listen_wsi(wsi);

	lws_pt_lock(pt, __func__); /* -------------------------------- pt { */

	if (__insert_wsi_socket_into_fds(cx, wsi)) {
		lwsl_notice("inserting wsi socket into fds failed\n");
		/* the caller closes the socket */
		wsi->io->desc.sockfd = LWS_SOCK_INVALID;
		__lws_free_wsi(wsi);
		lws_pt_unlock(pt); /* ------------------------------- } pt */
		return 1;
	}

	lws_dll2_remove(&wsi->pre_natal);
	lws_dll2_add_tail(&wsi->listen_list, &vh->listen_wsi);
	/* paused from the start if accepts are paused now */
	__lws_accept_listener_arm(wsi);

	lws_pt_unlock(pt); /* -------------------------------------- } pt */

	__lws_lc_tag(cx, &cx->lcg[LWSLCG_WSI], &wsi->lc, "listen|%s|%s|%d",
		     vh->name, vh->iface ? vh->iface : "", lh->port);

	return 0;
}

#if LWS_MAX_SMP > 1
/* on the pt's thread, under the context lock (lws_pt_handoff()) */

static void
lws_vhost_listen_wsi_handoff_cb(struct lws_context_per_thread *pt,
				struct lws *wsi, void *buf, size_t len)
{
	const struct lws_listen_handoff *lh =
				(const struct lws_listen_handoff *)buf;

	(void)wsi;

	if (!lh || len != sizeof(*lh))
		return;

	if (lws_vhost_listen_wsi(pt, lh))
		compatible_close(lh->sockfd);
}

/* the vhost went first */

static void
lws_vhost_listen_wsi_handoff_drop(struct lws_context_per_thread *pt,
				  struct lws *wsi, void *buf, size_t len)
{
	const struct lws_listen_handoff *lh =
				(const struct lws_listen_handoff *)buf;

	(void)pt;
	(void)wsi;

	if (lh && len == sizeof(*lh))
		compatible_close(lh->sockfd);
}
#endif

/*
 * Creates a single listen socket of a specific AF
 */

int
_lws_vhost_init_server_af(struct vh_sock_args *a)
{
	struct lws_context *cx = a->vhost->context;
	int n, opt = 1, limit = 1, san = 2;
#if LWS_MAX_SMP > 1
	int self = -1;
#endif
	struct lws_listen_handoff lh;
	lws_sockfd_type sockfd;
	int m = 0, is = 0;
#if defined(LWS_WITH_IPV6) && defined(IPV6_V6ONLY)
#if defined(LWS_WITH_IPV4)
	/*
	 * The v6 listener is v6-only, a separate AF_INET listener serves v4
	 */
	int value = 1;
#else
	/*
	 * IPv6-only build: no separate AF_INET listener can exist, so make
	 * the listener dual-stack by default, letting v4 peers still reach
	 * us via v4-mapped addresses.  Explicitly setting
	 * IPV6_V6ONLY_MODIFY|_VALUE still forces v6-only.
	 */
	int value = lws_check_opt(a->vhost->options,
				  LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY |
				  LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE);
#endif
#endif

	(void)opt;

	lwsl_info("%s: af %d\n", __func__, (int)a->af);

	if (lws_vhost_foreach_listen_wsi(a->vhost->context, a, check_extant))
		return 0;

deal:

	if (!san--)
		return -1;

	if (a->vhost->iface && (!a->info || !a->info->vh_listen_sockfd)) {

		/*
		 * let's check before we do anything else about the disposition
		 * of the interface he wants to bind to...
		 */
		is = lws_socket_bind(a->vhost, NULL, LWS_SOCK_INVALID,
				     a->vhost->listen_port, a->vhost->iface,
				     a->af);
		lwsl_debug("initial if check says %d\n", is);

		if (is == LWS_ITOSA_BUSY)
			/* treat as fatal */
			return -1;

		/*
		 * A usable-looking iface doesn't take us off the deferred
		 * list: socket() or bind() can still fail.  We only come off
		 * it once we really listen, when the periodic retry sees
		 * _lws_vhost_init_server() succeed, or the vhost goes away.
		 */

		if (is < LWS_ITOSA_USABLE)
			lws_vhost_listen_defer(a->vhost);

		/*
		 * Retrying a deferred vhost (no info), the iface still has no
		 * address for this af: it goes on waiting, and that doesn't
		 * stop its other af from listening
		 */

		switch (is) {
		default:
			break;
		case LWS_ITOSA_NOT_EXIST:
			/* can't add it */
			if (!a->info)
				return 1;

			/* first time */
			lwsl_err("%s: VH %s: iface %s port %d DOESN'T EXIST\n",
				 __func__, a->vhost->name, a->vhost->iface,
				 a->vhost->listen_port);

			return (a->info->options &
				LWS_SERVER_OPTION_FAIL_UPON_UNABLE_TO_BIND) ==
				LWS_SERVER_OPTION_FAIL_UPON_UNABLE_TO_BIND ?
				-1 : 1;

		case LWS_ITOSA_NOT_USABLE:
			/* can't add it */
			if (!a->info)
				return 1;

			/* first time */
			lwsl_err("%s: VH %s: iface %s port %d NOT USABLE\n",
				 __func__, a->vhost->name, a->vhost->iface,
				 a->vhost->listen_port);

			return (a->info->options &
				LWS_SERVER_OPTION_FAIL_UPON_UNABLE_TO_BIND) ==
				LWS_SERVER_OPTION_FAIL_UPON_UNABLE_TO_BIND ?
				-1 : 1;
		}
	} else {
		if (a->info && a->info->vh_listen_sockfd) {
			a->vhost->iface = "inherited";
			a->vhost->listen_port = a->info->port;
		}
	}

	(void)n;
#if defined(__linux__)
	/*
	 * A Unix domain sockets cannot be bound multiple times, even if we
	 * set the SO_REUSE* options on.
	 *
	 * However on recent linux, each thread is able to independently listen.
	 *
	 * So we can assume creating just one listening socket for a multi-
	 * threaded environment will typically work.
	 */
	if (a->af != AF_UNIX)
		limit = cx->count_threads;
#endif

	if (cx->lws_stub && !LWS_UNIX_SOCK_ENABLED(a->vhost))
		limit = 0;

#if LWS_MAX_SMP > 1
	/*
	 * On a service thread, the other pts' listeners are made by their
	 * own threads.  Otherwise the pts aren't being serviced yet, eg, we
	 * are creating the context, and we make them all.
	 */
	if (cx->count_threads > 1)
		self = lws_pthread_self_to_tsi(cx);
#endif

	for (m = 0; m < limit; m++) {

		if (a->info && a->info->vh_listen_sockfd)
		{
#if defined(_WIN32)
			if (!DuplicateHandle(GetCurrentProcess(),
					(HANDLE)a->info->vh_listen_sockfd,
					GetCurrentProcess(), (HANDLE*)&sockfd, 0,
					FALSE, DUPLICATE_SAME_ACCESS))
				sockfd = LWS_SOCK_INVALID;
#else
#if defined(LWS_PLAT_FREERTOS)
			sockfd = a->info->vh_listen_sockfd;
#else
			sockfd = dup(a->info->vh_listen_sockfd);
#endif
#endif
		}
		else
			sockfd = lws_fi(&a->vhost->fic, "listenskt") ?
					LWS_SOCK_INVALID :
					socket(a->af, SOCK_STREAM, 0);

		if (sockfd == LWS_SOCK_INVALID) {
			lwsl_err("%s: ERROR opening socket: af %d, errno %d\n",
				 __func__, (int)a->af, LWS_ERRNO);
			/*
			 * Eg, EMFILE: transient, so a vhost restricted to an
			 * iface gets another go later, like one whose iface
			 * wasn't up yet
			 */
			if (a->vhost->iface && (!a->info ||
						!a->info->vh_listen_sockfd))
				lws_vhost_listen_defer(a->vhost);
			return 1;
		}

#if defined(WIN32) && defined(LWS_WITH_UNIX_SOCK)
		if (a->af != AF_UNIX) {
#endif
#if (defined(WIN32) || defined(_WIN32)) && defined(SO_EXCLUSIVEADDRUSE)
		/*
		 * only accept that we are the only listener on the port
		 * https://msdn.microsoft.com/zh-tw/library/
		 *    windows/desktop/ms740621(v=vs.85).aspx
		 *
		 * for lws, to match Linux, we default to exclusive listen
		 */
		if (!lws_check_opt(a->vhost->options,
				LWS_SERVER_OPTION_ALLOW_LISTEN_SHARE)) {
			if (setsockopt(sockfd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
				       (const void *)&opt, sizeof(opt)) < 0) {
				lwsl_err("reuseaddr failed\n");
				compatible_close(sockfd);
				return -1;
			}
		} else
#endif

#if defined(SO_REUSEADDR)
		/*
		 * allow us to restart even if old sockets in TIME_WAIT
		 */
		if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR,
			       (const void *)&opt, sizeof(opt)) < 0) {
			lwsl_err("reuseaddr failed\n");
			compatible_close(sockfd);
			return -1;
		}
#endif
#if defined(WIN32) && defined(LWS_WITH_UNIX_SOCK)
		}
#endif

#if defined(LWS_WITH_IPV6) && defined(IPV6_V6ONLY)
		/*
		 * If we have an ipv6 listen socket, in dual builds it only
		 * accepts ipv6 since there is a separate ipv4 listen socket
		 * as well (if ipv4 is enabled).  In IPv6-only builds it is
		 * dual-stack by default so v4-mapped peers can reach us.
		 */
		if (a->af == AF_INET6 && (!a->info || !a->info->vh_listen_sockfd) &&
		    setsockopt(sockfd, IPPROTO_IPV6, IPV6_V6ONLY,
			       (const void*)&value, sizeof(value)) < 0) {
			lwsl_err("ipv6 only failed\n");

			compatible_close(sockfd);
			return -1;
		}
#endif

#if defined(__linux__) && defined(SO_REUSEPORT)
		/* keep coverity happy */
#if LWS_MAX_SMP > 1
		n = 1;
#else
		n = lws_check_opt(a->vhost->options,
				  LWS_SERVER_OPTION_ALLOW_LISTEN_SHARE);
#endif
		if (n || cx->count_threads > 1) /* ... also implied by threads > 1 */
			if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEPORT,
					(const void *)&opt, sizeof(opt)) < 0) {
				lwsl_info("reuseport failed\n");
//				compatible_close(sockfd);
//				return -1;
			}
#endif
#if defined(LWS_WITH_UNIX_SOCK)
		lws_plat_set_socket_options(a->vhost, sockfd, a->af == AF_UNIX);
#else
		lws_plat_set_socket_options(a->vhost, sockfd, 0);
#endif

		if (!a->info || !a->info->vh_listen_sockfd) {
			if (a->vhost->listen_port &&
			    (lws_fi(&a->vhost->fic, "listen_port_taken")
#if defined(LWS_WITH_IPV6)
			     || (a->af == AF_INET6 &&
				 lws_fi(&a->vhost->fic, "listen_port_taken_v6"))
#endif
			    ))
				/* as if something has the port in this af */
				is = LWS_ITOSA_BUSY;
			else
				is = lws_socket_bind(a->vhost, NULL, sockfd,
						     a->vhost->listen_port,
						     a->vhost->iface, a->af);

			if (is == LWS_ITOSA_BUSY) {
				/* treat as fatal */
				compatible_close(sockfd);

				return -1;
			}

			/*
			 * There is a race where the network device may come up and then
			 * go away and fail here.  So correctly handle unexpected failure
			 * here despite we earlier confirmed it.
			 */
			if (is < 0) {
				lwsl_info("%s: lws_socket_bind says %d\n", __func__, is);
				compatible_close(sockfd);
				if (a->vhost->iface)
					goto deal;
				return -1;
			}
		}

#if defined(WIN32) && defined(TCP_FASTOPEN)
		if (a->vhost->fo_listen_queue) {
			int optval = 1;
			if (setsockopt(sockfd, IPPROTO_TCP, TCP_FASTOPEN,
				       (const char*)&optval, sizeof(optval)) < 0) {
#if (_LWS_ENABLED_LOGS & LLL_WARN)
				int error = LWS_ERRNO;
				lwsl_warn("%s: TCP_NODELAY failed with error %d\n",
						__func__, error);
#endif
			}
		}
#else
#if defined(TCP_FASTOPEN)
		if (a->vhost->fo_listen_queue) {
			int qlen = a->vhost->fo_listen_queue;

			if (setsockopt(sockfd, SOL_TCP, TCP_FASTOPEN,
				       &qlen, sizeof(qlen)))
				lwsl_warn("%s: TCP_FASTOPEN failed\n", __func__);
		}
#endif
#endif

		if (listen(sockfd, LWS_SOMAXCONN) < 0) {
			lwsl_err("listen failed with error %d\n", LWS_ERRNO);
			goto bail;
		}

#ifdef LWS_WITH_UNIX_SOCK
		if (!LWS_UNIX_SOCK_ENABLED(a->vhost))
#endif
		{
			a->vhost->listen_port = is;
			lwsl_debug("%s: lws_socket_bind says %d\n", __func__, is);
		}
		if (a->info && a->info->vh_listen_sockfd)
			a->vhost->listen_port = a->info->port;

		lh.vh		= a->vhost;
		lh.sockfd	= sockfd;
		lh.af		= a->af;
		lh.port		= a->vhost->listen_port;

#if LWS_MAX_SMP > 1
		/*
		 * The listen wsi goes in pt m's fds, which only pt m's thread
		 * may change while it services.  If that isn't us, its own
		 * thread makes it, a little later: until then, connects wait
		 * in the backlog.  A vhost going before then purges it, and
		 * the socket is closed.
		 */
		if (self >= 0 && m != self &&
		    !lws_pt_handoff(&cx->pt[m], NULL, a->vhost,
				    lws_vhost_listen_wsi_handoff_cb,
				    lws_vhost_listen_wsi_handoff_drop,
				    &lh, sizeof(lh)))
			continue;
#endif

		if (lws_vhost_listen_wsi(&cx->pt[m], &lh))
			goto bail;

	} /* for each thread able to independently listen */

	if (!lws_check_opt(cx->options, LWS_SERVER_OPTION_EXPLICIT_VHOSTS)) {
#ifdef LWS_WITH_UNIX_SOCK
		if (a->af == AF_UNIX)
			lwsl_info(" Listening on \"%s\"\n", a->vhost->iface);
		else
#endif
			lwsl_info(" Listening on %s:%d\n",
					a->vhost->iface ? a->vhost->iface : "*",
					a->vhost->listen_port);
        }

	// info->port = vhost->listen_port;

	return 0;

bail:
	lwsl_err("%s: bailing\n", __func__);
	compatible_close(sockfd);

	return -1;
}


/*
 * The result of listening in two afs, each 0 listening, 1 waiting for the
 * iface to have an address for it, or < 0 failed: a failure in either fails,
 * else waiting in either waits
 */

static int
lws_listen_afs_result(int n, int m)
{
	if (n < 0 || m < 0)
		return -1;

	return n || m;
}

/*
 * Close the listen sockets a vhost has so far, during its server init
 */

static void
lws_vhost_init_server_unlisten(struct lws_vhost *vhost)
{
	/*
	 * Every pt has a listener of its own: closing one is a timeout set on
	 * it, which is how another thread's wsi may be closed
	 */
	lws_context_assert_lock_held(vhost->context);

	/* those still to be made on their own threads close their sockets */
	lws_pt_handoff_purge_vhost(vhost);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhost->listen_wsi)) {
		struct lws *wsi = lws_container_of(d, struct lws, listen_list);

		lws_dll2_remove(&wsi->listen_list);
		lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
	} lws_end_foreach_dll_safe(d, d1);
}

int
_lws_vhost_init_server(const struct lws_context_creation_info *info,
		       struct lws_vhost *vhost)
{
	struct vh_sock_args a;
	int n, m, tries = 0, waiting = 0;
#if defined(LWS_ROLE_QUIC)
	int single_af = 0;
#endif
#if defined(LWS_WITH_IPV6)
	int v6_first;
#endif

	a.info = info;
	a.vhost = vhost;

	if (info) {
		vhost->iface = info->iface;
		vhost->listen_port = info->port;
	}

	/* set up our external listening socket we serve on */

	if (vhost->listen_port == CONTEXT_PORT_NO_LISTEN ||
	    vhost->listen_port == CONTEXT_PORT_NO_LISTEN_SERVER)
		return 0;

	if (info && info->vh_listen_sockfd) {
		a.af = AF_UNSPEC;
		goto single;
	}

	/*
	 * Let's figure out what AF(s) we want this vhost to listen on.
	 *
	 * We want AF_UNIX alone if that's what's told
	 */

#if defined(LWS_WITH_UNIX_SOCK)
	/*
	 * If unix socket, ask for that and we are done
	 */
	if (LWS_UNIX_SOCK_ENABLED(vhost)) {
		a.af = AF_UNIX;
		return _lws_vhost_init_server_af(&a);
	}
#endif

	/*
	 * We may support both ipv4 and ipv6, but get a numeric vhost listen
	 * iface that is unambiguously ipv4 or ipv6, meaning we can only listen
	 * for the related AF then.
	 */

	if (vhost->iface) {
		uint8_t buf[16];
		int q;

		q = lws_parse_numeric_address(vhost->iface, buf, sizeof(buf));

		if (q == 4) {
#if defined(LWS_WITH_IPV4)
			if (LWS_IPV4_ENABLED(vhost)) {
				a.af = AF_INET;
				goto single;
			}
#elif defined(LWS_WITH_IPV6)
			/*
			 * IPv6-only build: as with client connects, take the
			 * v4 literal as v4-mapped ::ffff:a.b.c.d.  The v6
			 * listener is dual-stack in these builds, unless the
			 * vhost forced it v6-only, when no v4 peer can reach it
			 */
			if (LWS_IPV6_ENABLED(vhost) &&
			    !lws_check_opt(vhost->options,
					   LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY |
					   LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE)) {
				a.af = AF_INET6;
				goto single;
			}
#endif
			/*
			 * Not 1, which means an iface that may appear later:
			 * this one never can, so fail the vhost creation
			 */
			lwsl_err("%s: ipv4 not supported on %s\n", __func__,
					vhost->name);
			return -1;
		}

		if (q == 16) {
#if defined(LWS_WITH_IPV6)
			if (LWS_IPV6_ENABLED(vhost)) {
				a.af = AF_INET6;
				goto single;
			}
#endif
			lwsl_err("%s: ipv6 not supported on %s\n", __func__,
					vhost->name);
			return -1;
		}
	}

	/*
	 * ... if we make it here, we would want to listen on AF_INET and
	 * AF_INET6 unless one or the other is forbidden
	 */

again:
	n = 0;
#if defined(LWS_WITH_IPV6)
	/*
	 * Asked for any free port, the first af's bind chooses it.  When the
	 * other af has the port it chose, choosing again in the same af can
	 * keep finding ports the other af has: on Sai's macOS, ipv4 chose 8
	 * ports in a row that ipv6 had.  So each time we start again, the
	 * other af chooses.
	 */
	v6_first = tries & 1;

	/*
	 * An af that waits for the iface to have an address for it (1) doesn't
	 * stop the other one from listening, eg, an iface with ipv6 but no
	 * ipv4 address.  Only a failure (< 0) does.
	 */

	if (v6_first && LWS_IPV6_ENABLED(vhost)) {
		a.af = AF_INET6;
		n = _lws_vhost_init_server_af(&a);
	}

	if (n >= 0 && !(LWS_IPV6_ENABLED(vhost) &&
	      (vhost->options & LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY) &&
	      (vhost->options & LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE))) {
#endif
#if defined(LWS_WITH_IPV4)
		if (LWS_IPV4_ENABLED(vhost)) {
			a.af = AF_INET;
			m = _lws_vhost_init_server_af(&a);
			n = lws_listen_afs_result(n, m);
		}
#endif

#if defined(LWS_WITH_IPV6)
	}

	if (n >= 0 && !v6_first && LWS_IPV6_ENABLED(vhost)) {
		a.af = AF_INET6;
		m = _lws_vhost_init_server_af(&a);
		n = lws_listen_afs_result(n, m);
	}
#endif

	if (n < 0 && info && !info->port &&
	    lws_dll2_count(&vhost->listen_wsi) &&
	    ++tries < LWS_VHOST_ANY_PORT_TRIES) {
		/*
		 * Asked for any free port, the first af's bind chose one, and
		 * a later af has to bind the same port number, which something
		 * may have in that af already.  Give up that port and start
		 * again with another, chosen by the other af.
		 *
		 * Not when the later af only waits for the iface to have an
		 * address for it (n is 1): nothing is wrong with the port,
		 * and the first af goes on listening on it.
		 */
		lwsl_vhost_notice(vhost, "port %d not free in every af, "
				  "trying another", vhost->listen_port);
		lws_vhost_init_server_unlisten(vhost);
		vhost->listen_port = 0;
		goto again;
	}
	if (n < 0 || (n && !vhost->iface))
		return n;

	/*
	 * An af waiting for the iface to have an address (1) keeps the vhost
	 * on the deferred list, to be tried again.  The other one may listen
	 * already, and has its quic listener too.
	 */
	waiting = n;

	goto check_quic;

single:
#if defined(LWS_ROLE_QUIC)
	single_af = 1;
#endif
	n = _lws_vhost_init_server_af(&a);
	if (n)
		return n;

check_quic:
#if defined(LWS_ROLE_QUIC)
	{
		const char *alpn = vhost->tls.alpn ? vhost->tls.alpn : vhost->context->tls.alpn_default;
		/*
		 * An iface that is not an address is a name: the udp listeners
		 * go where its tcp ones are, each af when it has one
		 */
		int named = vhost->iface && !single_af;

		if (!vhost->context->lws_stub &&
		    LWS_SSL_ENABLED(vhost) &&
		    alpn &&
		    (strstr(alpn, "h3") || strstr(alpn, "lws-quic")) &&
		    (named ||
		     !lws_vhost_foreach_listen_wsi(vhost->context, &a, check_extant_quic))) {
			/*
			 * The udp listener binds to the iface's address like
			 * the tcp one does, and, also like it, only to the
			 * device itself when .bind_iface asks for that (it
			 * needs CAP_NET_RAW, and on platforms without
			 * SO_BINDTODEVICE fails whatever the name)
			 */
#if !defined(LWS_PLAT_FREERTOS) && !defined(OPTEE_TA) && !defined(WIN32)
			const char *dev = vhost->bind_iface ? vhost->iface : NULL;
#else
			const char *dev = NULL;
#endif
			/*
			 * Both of a vhost's QUIC listeners, IPv6 and IPv4 (with
			 * V6ONLY), go on the same service thread, and so do
			 * their connections.  A client migrating to the other
			 * family arrives on the other listener, which finds its
			 * connection among its sibling's and processes it
			 * there: on any other thread, that is two threads
			 * driving one connection (G-544).
			 */
			int qtsi = -1,
			    /* as if something has the port in udp */
			    taken = lws_fi(&vhost->fic, "listen_port_taken_quic"),
			    qfail = taken;

			if (named && !taken)
				qfail = lws_vhost_quic_listen_iface(vhost, dev);
#if defined(LWS_WITH_IPV6)
			if (!named && !taken && LWS_IPV6_ENABLED(vhost)) {
				const char *ads6 = vhost->iface ? vhost->iface : "::";
				struct lws *q = lws_create_adopt_udp_tsi(vhost, ads6,
						vhost->listen_port, LWS_CAUDP_BIND,
						"quic", dev, NULL, qtsi, NULL,
						NULL, "quic_listen");

				if (q)
					qtsi = q->tsi;
				else
					qfail = 1;
			}
#endif
#if defined(LWS_WITH_IPV4)
			if (!named && !taken && LWS_IPV4_ENABLED(vhost) &&
			    (!vhost->iface || !LWS_IPV6_ENABLED(vhost) ||
			    (vhost->options & LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE))) {
				const char *ads4 = vhost->iface ? vhost->iface : "0.0.0.0";
				if (!lws_create_adopt_udp_tsi(vhost, ads4,
						vhost->listen_port, LWS_CAUDP_BIND,
						"quic", dev, NULL, qtsi, NULL,
						NULL, "quic_listen"))
					qfail = 1;
			}
#endif
			if (qfail && info && !info->port &&
			    ++tries < LWS_VHOST_ANY_PORT_TRIES) {
				/*
				 * Asked for any free port, the tcp bind chose
				 * one, but the udp listener must have the same
				 * number, and something may have it in udp
				 * already: eg, any udp client socket's
				 * ephemeral port.  Give up that port and start
				 * again with another, as for the tcp afs.
				 */
				lwsl_vhost_notice(vhost, "port %d not free "
						  "for QUIC, trying another",
						  vhost->listen_port);
				lws_vhost_init_server_unlisten(vhost);
				vhost->listen_port = 0;
				if (single_af)
					goto single;
				goto again;
			}
			if (qfail)
				lwsl_vhost_err(vhost, "Failed to bind QUIC UDP "
					       "listener on port %d",
					       vhost->listen_port);
		}
	}
#endif
	return waiting;
}

#if defined(LWS_WITH_NETLINK)
/*
 * returns nonzero if the listen socket of wsi has to move: its vhost's iface
 * lost the address it is bound to.
 *
 * While the iface has that address, the socket stays on it, also when a new
 * bind would choose another of the iface's addresses now: an address added to
 * an iface doesn't take a server away from the one it is reached at.
 *
 * Except from a link-local ipv6 address, the first one an iface has after its
 * link came up, and all a vhost that waited for it could bind then: when a
 * wider one follows, a new bind chooses that, and so do we.
 *
 * The af is the bound one, so a QUIC udp listener is checked like a tcp one.
 */

static int
lws_listen_wsi_iface_moved(struct lws *wsi)
{
	struct lws_vhost *vh = wsi->a.vhost;
	socklen_t len = sizeof(lws_sockaddr46);
	lws_sockaddr46 bound;
#if defined(LWS_WITH_IPV6)
	lws_sockaddr46 now;
#endif

	memset(&bound, 0, sizeof(bound));
	if (getsockname(wsi->io->desc.sockfd, (struct sockaddr *)&bound, &len))
		/* we can't tell, leave it as it is */
		return 0;

	if (!lws_plat_iface_has_ads(vh->iface, &bound))
		return 1;

#if defined(LWS_WITH_IPV6)
	if (bound.sa4.sin_family != AF_INET6 ||
	    !IN6_IS_ADDR_LINKLOCAL(&bound.sa6.sin6_addr))
		return 0;

	/* what lws_socket_bind() would bind an ipv6 listen socket to now */

	memset(&now, 0, sizeof(now));
	now.sa6.sin6_family = AF_INET6;

	return lws_interface_to_sa(1, vh->iface, (struct sockaddr_in *)&now,
				   sizeof(now.sa6)) == LWS_ITOSA_USABLE &&
	       !lws_sa46_is_ipv4_mapped(&now) &&
	       !IN6_IS_ADDR_LINKLOCAL(&now.sa6.sin6_addr);
#else
	return 0;
#endif
}

/*
 * The addresses of an interface changed.
 *
 * A vhost listening on an iface by name bound its listen sockets to the
 * addresses the iface had then, and they stay bound to them whatever happens
 * to the iface afterwards.  We close the listen sockets whose address the
 * iface lost, see lws_listen_wsi_iface_moved(), and listen again: the
 * vhost's other listen sockets are kept, and _lws_vhost_init_server() reuses
 * them.  Tcp connections already accepted have their own sockets and are not
 * affected.  Quic ones use their udp listener's socket, and go with it: the
 * address they were at is gone.
 *
 * If the iface has no usable address now for an af, or binding to it fails
 * (eg, an ipv6 address still tentative while DAD runs), the vhost goes on the
 * deferred list, like one whose iface was not up when it was created.  Those
 * try again now too, rather than at the next periodic check.
 */

void
lws_vhost_iface_addr_change(struct lws_context *cx)
{
	struct lws_vhost *vh;
	uint8_t buf[16];

	lws_context_lock(cx, __func__); /* ------------------------- cx { */

	for (vh = lws_vhost_first(cx); vh; vh = lws_vhost_next(vh)) {
		int moved = 0;

		/* only an iface given by name can have its address change */

		if (vh->being_destroyed || !vh->iface ||
		    vh->listen_port == CONTEXT_PORT_NO_LISTEN ||
		    vh->listen_port == CONTEXT_PORT_NO_LISTEN_SERVER ||
		    LWS_UNIX_SOCK_ENABLED(vh) ||
		    !strcmp(vh->iface, "inherited") ||
		    lws_parse_numeric_address(vh->iface, buf, sizeof(buf)) > 0)
			continue;

		/*
		 * Closing one pt's listener is a timeout set on it, so the
		 * socket is still bound for a while: the new one binds to
		 * another address, or fails and is tried again later
		 */

		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				      lws_dll2_get_head(&vh->listen_wsi)) {
			struct lws *wsi = lws_container_of(d, struct lws,
							   listen_list);

			if (lws_listen_wsi_iface_moved(wsi)) {
				lws_dll2_remove(&wsi->listen_list);
				lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
				moved = 1;
			}
		} lws_end_foreach_dll_safe(d, d1);

		if (moved)
			lwsl_vhost_notice(vh, "iface %s address changed, "
					  "listening again", vh->iface);
		else
			if (lws_dll2_is_detached(&vh->no_listener_vlist))
				continue;

		if (_lws_vhost_init_server(NULL, vh)) {
			lws_vhost_listen_defer(vh);
			continue;
		}

		if (!lws_dll2_is_detached(&vh->no_listener_vlist)) {
			lwsl_vhost_notice(vh, "listening on iface %s",
					  vh->iface);
			lws_dll2_remove(&vh->no_listener_vlist);
		}
	}

	lws_context_unlock(cx); /* --------------------------------- } cx */
}
#endif
