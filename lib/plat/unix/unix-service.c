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

#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "private-lib-core.h"

int
lws_poll_listen_fd(struct lws_pollfd *fd)
{
	return poll(fd, 1, 0);
}

int
_lws_plat_service_forced_tsi(struct lws_context *context, int tsi)
{
	struct lws_context_per_thread *pt = &context->pt[tsi];
	int m, n, r;

	r = lws_service_flag_pending(context, tsi);

	/* any socket with events to service? */
	for (n = 0; n < (int)pt->fds_count; n++) {
		lws_sockfd_type fd = pt->fds[n].fd;

		if (!pt->fds[n].revents)
			continue;

		m = lws_service_fd_tsi(context, &pt->fds[n], tsi);
		if (m < 0) {
			lwsl_err("%s: lws_service_fd_tsi returned %d\n",
				 __func__, m);
			return -1;
		}

		/* if something closed, retry this slot since may have been
		 * swapped with end fd */
		if (m && pt->fds[n].fd != fd)
			n--;
	}

	lws_service_do_ripe_rxflow(pt);

	return r;
}

#define LWS_POLL_WAIT_LIMIT 2000000000

int
_lws_plat_service_tsi(struct lws_context *context, int timeout_ms, int tsi)
{
	struct lws_foreign_thread_pollfd *ftp;
	volatile struct lws_context_per_thread *vpt;
	struct lws_dll2 *head;
	struct lws_context_per_thread *pt;
	lws_usec_t timeout_us, us;
#if defined(LWS_WITH_WAKE_LOGGING)
	unsigned int u;
	char hu[25];
	lws_usec_t a1;
#endif
#if defined(LWS_WITH_SYS_METRICS)
	lws_usec_t a;
#endif
#if defined(LWS_WITH_SYS_METRICS) || defined(LWS_WITH_WAKE_LOGGING)
	lws_usec_t b = 0;
#endif
	int n;
#if (defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)) || defined(LWS_WITH_TLS)
	int m;
#endif

	/* stay dead once we are dead */

	if (!context)
		return 1;

#if defined(LWS_WITH_SYS_METRICS)
	b =
#endif
			us = lws_now_usecs();

	pt = &context->pt[tsi];
	vpt = (volatile struct lws_context_per_thread *)pt;

	if (timeout_ms < 0)
		timeout_ms = 0;
	else
		/* force a default timeout of 23 days */
		timeout_ms = LWS_POLL_WAIT_LIMIT;
	timeout_us = ((lws_usec_t)timeout_ms) * LWS_US_PER_MS;

	if (context->event_loop_ops->run_pt)
		context->event_loop_ops->run_pt(context, tsi);

	if (!pt->service_tid_detected && lws_dll2_get_head(&context->vhost_list_owner)) {
		lws_fakewsi_def_plwsa(pt);

		lws_fakewsi_prep_plwsa_ctx(context);

		pt->service_tid = lws_vhost_first(context)->protocols[0].callback(
					(struct lws *)plwsa,
					LWS_CALLBACK_GET_THREAD_ID,
					lws_vhost_first(context)->protocols[0].user,
					NULL, 0);
		pt->service_tid_detected = 1;
	}

	lws_context_lock(pt->context, __func__); /* cx then pt */
	lws_pt_lock(pt, __func__);
	/*
	 * service ripe scheduled events, and limit wait to next expected one
	 */
	us = __lws_sul_service_ripe(&pt->pt_sul_owner[0].owner,
				    LWS_COUNT_PT_SUL_OWNERS, us);
	if (us && us < timeout_us)
		/*
		 * If something wants zero wait, that's OK, but if the next sul
		 * coming ripe is an interval less than our wait resolution,
		 * bump it to be the wait resolution.
		 */
		timeout_us = us < context->us_wait_resolution ?
					context->us_wait_resolution : us;

	lws_pt_unlock(pt);
	lws_context_unlock(pt->context);

	/*
	 * is there anybody with pending stuff that needs service forcing?
	 */
	if (!lws_service_adjust_timeout(context, 1, tsi))
		timeout_us = 0;

	/*
	 * poll() waits in ms: round up, so a timer not due yet is slept until
	 * rather than woken short of and then spun on until it is due.  It
	 * can't wrap poll()'s signed int ms, timeout_us is at most
	 * LWS_POLL_WAIT_LIMIT ms
	 */

	timeout_us = lws_us_to_ms_ceil(timeout_us); /* ms now */

#if defined(LWS_WITH_SYS_METRICS)
	a = lws_now_usecs() - b;
#endif
#if defined(LWS_WITH_WAKE_LOGGING)
	a1 = lws_now_usecs();
	lws_humanize(hu, sizeof(hu), (uint64_t)(timeout_us * LWS_US_PER_MS), humanize_schema_us);
	lwsl_cx_notice(context, "event loop: entering sleep... scheduled wake after %s", hu);
#endif
	vpt->inside_poll = 1;
	lws_memory_barrier();
	n = poll(pt->fds, pt->fds_count, (int)timeout_us /* ms now */ );
	vpt->inside_poll = 0;
	lws_memory_barrier();

#if defined(LWS_WITH_SYS_METRICS) || defined(LWS_WITH_WAKE_LOGGING)
	b = lws_now_usecs();
#endif
#if defined(LWS_WITH_WAKE_LOGGING)
	lws_humanize(hu, sizeof(hu), (uint64_t)(b - a1), humanize_schema_us);
	lwsl_cx_notice(context, "event loop: WOKE after %s, %d fds ready", hu, n);
	for (u = 0; u < pt->fds_count; u++) {
		struct lws *wsi;
		struct lws_pollfd *pfd = &vpt->fds[u];

		if (lws_socket_is_valid(pfd->fd) &&
		    (pfd->revents & (POLLIN | POLLOUT | POLLERR))) {
			wsi = wsi_from_fd_tsi(context, tsi, pfd->fd);
#if defined(LWS_WITH_SECURE_STREAMS)
			if (wsi->for_ss && wsi->a.opaque_user_data) {
				lws_ss_handle_t *fih = (lws_ss_handle_t *)wsi->a.opaque_user_data;

				lwsl_ss_notice(fih, "    ready fd %d, %s %s %s, SS policy %s", pfd->fd,
					pfd->revents & POLLIN ? "POLLIN" : "",
					pfd->revents & POLLOUT ? "POLLOUT" : "",
					pfd->revents & POLLERR ? "POLLERR": "",
					fih->policy ? fih->policy->streamtype : "(null)");
			} else
#endif
			lwsl_wsi_notice(wsi, "    ready fd %d, %s %s %s, protocol %s", pfd->fd,
					pfd->revents & POLLIN ? "POLLIN" : "",
					pfd->revents & POLLOUT ? "POLLOUT" : "",
					pfd->revents & POLLERR ? "POLLERR": "",
					wsi->a.protocol ? wsi->a.protocol->name : "(null)");
		}
	}
#endif

	/* Collision will be rare and brief.  Spin until it completes */
	while (vpt->foreign_spinlock)
		;

	/*
	 * At this point we are not inside a foreign thread pollfd
	 * change, and we have marked ourselves as outside the poll()
	 * wait.  So we are the only guys that can modify the
	 * lws_foreign_thread_pollfd list on the pt.  Drain the list
	 * and apply the changes to the affected pollfds in the correct
	 * order.
	 */

	lws_pt_lock(pt, __func__);

	/* head read still via the volatile pt view: the helpers take a
	 * non-volatile owner pointer, so this one stays a direct read.  The
	 * list is nearly always empty: no container_of() on a NULL head */
	head = (struct lws_dll2 *)vpt->foreign_pfd_owner.head;
	ftp = head ? lws_container_of(head, struct lws_foreign_thread_pollfd,
				      list) : NULL;
	while (ftp) {
		struct lws *wsi;
		struct lws_pollfd *pfd;
		struct lws_dll2 *d = lws_dll2_get_next(&ftp->list);

		pfd = &vpt->fds[ftp->fd_index];
		if (lws_socket_is_valid(pfd->fd)) {
			wsi = wsi_from_fd_tsi(context, tsi, pfd->fd);
			if (wsi)
				__lws_change_pollfd((struct lws *)wsi,
						    ftp->_and, ftp->_or);
		}
#if defined(LWS_WITH_WAKE_LOGGING)
		else
			lwsl_cx_notice(context, "*** WOKE on Invalid fd in foreign pfd list");
#endif
		lws_dll2_remove(&ftp->list);
		lws_free((void *)ftp);
		ftp = d ? lws_container_of(d, struct lws_foreign_thread_pollfd,
					   list) : NULL;
	}
	lws_memory_barrier();

	lws_pt_unlock(pt);

#if (defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)) || defined(LWS_WITH_TLS)
	m = 0;
#endif
#if defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)
	m |= !!pt->ws.rx_draining_ext_list;
#endif

#if defined(LWS_WITH_TLS)
	if (pt->context->tls_ops &&
	    pt->context->tls_ops->fake_POLLIN_for_buffered)
		m |= pt->context->tls_ops->fake_POLLIN_for_buffered(pt);
#endif

	if (
#if (defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)) || defined(LWS_WITH_TLS)
		!m &&
#endif
		!n) /* nothing to do */
		lws_service_do_ripe_rxflow(pt);
	else
		if (_lws_plat_service_forced_tsi(context, tsi) < 0)
			return -1;

#if defined(LWS_WITH_SYS_METRICS)
	lws_metric_event(context->mt_service, METRES_GO,
			 (u_mt_t) (a + (lws_now_usecs() - b)));
#endif

	if (pt->destroy_self) {
		lws_context_destroy(pt->context);
		return -1;
	}

	return 0;
}

int
lws_plat_service(struct lws_context *context, int timeout_ms)
{
	return _lws_plat_service_tsi(context, timeout_ms, 0);
}
