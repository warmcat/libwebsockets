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

/*
 * The big lookup scheme's table, indexed by fd, is the context's, and with
 * LWS_MAX_SMP > 1 each pt enters and clears its own wsi's fds in it under only
 * its own pt lock.  An fd is only one thread's at a time: a thread clears its
 * entry before it closes the fd, and the fd can only be another thread's, to
 * enter, once the kernel gave it out again after that.  The kernel orders
 * those, not a lock, so the entries are read and written whole, as relaxed
 * atomics where the compiler has them, which also tells a thread sanitizer
 * they are meant.  The compilers with the __atomic builtins define
 * __ATOMIC_RELAXED, gcc before 4.7 does not have them.
 */
#if defined(__ATOMIC_RELAXED)
#define lookup_get(_cx, _fd) __atomic_load_n(&(_cx)->lws_lookup[(_fd) - \
			lws_plat_socket_offset()], __ATOMIC_RELAXED)
#define lookup_set(_cx, _fd, _w) __atomic_store_n(&(_cx)->lws_lookup[(_fd) - \
			lws_plat_socket_offset()], (_w), __ATOMIC_RELAXED)
#else
#define lookup_get(_cx, _fd) ((_cx)->lws_lookup[(_fd) - \
			lws_plat_socket_offset()])
#define lookup_set(_cx, _fd, _w) ((_cx)->lws_lookup[(_fd) - \
			lws_plat_socket_offset()] = (_w))
#endif

/*
 * The small lookup scheme's slots: all of them, or with tsi >= 0, only
 * service thread tsi's
 */

static struct lws_fd_slot *
lookup_slots(const struct lws_context *cx, int tsi, struct lws_fd_slot **done)
{
	struct lws_fd_slot *s = cx->lws_lookup_slots;

	if (tsi < 0) {
		*done = s + (size_t)cx->count_threads * cx->fd_limit_per_thread;

		return s;
	}

	s += (size_t)tsi * cx->fd_limit_per_thread;
	*done = s + cx->fd_limit_per_thread;

	return s;
}

/*
 * The wsi fd was entered for.  In the small lookup scheme, an fd is only in
 * the slots of the thread its wsi is serviced on, and each thread's slots
 * change only under its pt lock, so a thread finding one of its own fds
 * must look in only its own slots, tsi: another thread's are changing under
 * a lock it doesn't hold.  With tsi -1, all the slots are searched.
 */

struct lws *
wsi_from_fd_tsi(const struct lws_context *context, int tsi, int fd)
{
	struct lws_fd_slot *s, *done;

	if (!context->max_fds_unrelated_to_ulimit)
		return lookup_get(context, fd);

	if (fd < 0)
		return NULL;

	for (s = lookup_slots(context, tsi, &done); s < done; s++)
		if (s->fd == fd)
			return s->wsi;

	return NULL;
}

/*
 * For a caller that doesn't know the fd's thread: on a service thread, it is
 * one of that thread's fds, eg, an event library or TLS callback about it
 */

struct lws *
wsi_from_fd(const struct lws_context *context, int fd)
{
	return wsi_from_fd_tsi(context, lws_pthread_self_to_tsi(
					(struct lws_context *)context), fd);
}

#if defined(_DEBUG)
int
sanity_assert_no_wsi_traces(const struct lws_context *context, struct lws *wsi)
{
	struct lws_fd_slot *s, *done;
	int occurrences = 0;
	int expected = 0;

#if defined(LWS_WITH_CLIENT)
	if (lws_socket_is_valid(wsi->io->desc.sockfd))
		expected++;
	/*
	 * parallel_count is only ever nonzero while parallel_conns is
	 * allocated, but we are also called from the client connect
	 * failure paths, ie, from the OOM path where the racer array
	 * allocation itself just failed
	 */
	if (wsi->io->parallel_conns)
		for (int i = 0; i < wsi->io->parallel_count; i++)
			if (wsi->io->parallel_conns[i].is_valid)
				expected++;
#endif

	if (!context->max_fds_unrelated_to_ulimit)
		/* can't tell */
		return 0;

	/* slow fds handling: a wsi is only ever in its own thread's slots */

	for (s = lookup_slots(context, wsi->tsi, &done); s < done; s++)
		if (s->wsi == wsi)
			occurrences++;

	if (occurrences <= expected)
		return 0;

	assert(0); /* this wsi is still mentioned inside lws too many times */

	return 1;
}

int
sanity_assert_no_sockfd_traces(const struct lws_context *context,
			       lws_sockfd_type sfd)
{
#if LWS_MAX_SMP > 1
	/*
	 * We can't really do this test... another thread can accept and
	 * reuse the closed fd
	 */
	return 0;
#else
	struct lws_fd_slot *s, *done;

	if (sfd == LWS_SOCK_INVALID)
		return 0;

	if (!context->max_fds_unrelated_to_ulimit) {
		struct lws *w;

		if (!context->lws_lookup)
			return 0;

		w = lookup_get(context, sfd);
		if (!w)
			return 0;

		lwsl_err("%s: fd %d still in lws_lookup as %s (wsistate 0x%x, "
			 "fds pos %d, its sockfd %d)\n", __func__, (int)sfd,
			 lws_wsi_tag(w), (unsigned int)w->wsistate,
			 w->io->position_in_fds_table, (int)w->io->desc.sockfd);
		assert(0); /* the fd is still in use */
		return 1;
	}

	/* slow fds handling: confirm the sfd not already in use */

	if (!context->lws_lookup_slots)
		return 0;

	for (s = lookup_slots(context, -1, &done); s < done; s++)
		if (s->fd == sfd)
			break;

	if (s == done)
		return 0;

	lwsl_err("%s: fd %d still in lws_lookup_slots[%d] as %s (wsistate "
		 "0x%x, fds pos %d)\n", __func__, (int)sfd,
		 (int)(s - context->lws_lookup_slots), lws_wsi_tag(s->wsi),
		 (unsigned int)s->wsi->wsistate,
		 s->wsi->io->position_in_fds_table);
	assert(0); /* this fd is still in the tables */

	return 1;
#endif
}
#endif

/*
 * Enter wsi in the table for its current io->desc.sockfd: a client racing
 * connects is entered once for each of its racer sockets, with the racer fd
 * swapped into desc while it is.  The caller holds the wsi's pt lock.
 */

int
insert_wsi(const struct lws_context *context, struct lws *wsi)
{
	struct lws_fd_slot *s, *done;

	if (sanity_assert_no_wsi_traces(context, wsi))
		return 0;

	if (!context->max_fds_unrelated_to_ulimit) {
		assert(!lookup_get(context, wsi->io->desc.sockfd));

		lookup_set(context, wsi->io->desc.sockfd, wsi);

		return 0;
	}

	/* slow fds handling: confirm fd isn't already in use by a wsi */

	if (sanity_assert_no_sockfd_traces(context, wsi->io->desc.sockfd))
		return 0;

	/* find an empty slot of the wsi's own thread */

	for (s = lookup_slots(context, wsi->tsi, &done); s < done; s++)
		if (s->fd == LWS_SOCK_INVALID)
			break;

	if (s == done) {
		lwsl_err("%s: reached max fds\n", __func__);
		return 1;
	}

	s->wsi = wsi;
	s->fd = wsi->io->desc.sockfd;

	return 0;
}

/*
 * The caller holds the pt lock of tsi, the thread of the wsi the fd was
 * entered for, whose slots are the only ones it is in
 */

void
delete_from_fd_tsi(const struct lws_context *context, int tsi, int fd)
{
	struct lws_fd_slot *s, *done;

	if (!context->max_fds_unrelated_to_ulimit) {
		if (context->lws_lookup) {
			assert((int)context->max_fds > fd - lws_plat_socket_offset());
			lookup_set(context, fd, (struct lws *)NULL);
		}

		return;
	}

	/*
	 * slow fds handling: the fd is still open, so it is only in the
	 * slots of the thread whose wsi it is
	 */

	assert(context->lws_lookup_slots);

	if (fd < 0)
		return;

	for (s = lookup_slots(context, tsi, &done); s < done; s++)
		if (s->fd == fd) {
			s->fd = LWS_SOCK_INVALID;
			s->wsi = NULL;
			break;
		}

#if defined(_DEBUG)
	while (s < done) {
		if (s->fd == fd) {
			lwsl_err("%s: fd %d in lws_lookup_slots again at %d\n",
				 __func__, fd,
				 (int)(s - context->lws_lookup_slots));
			assert(0);
		}
		s++;
	}
#endif
}

/* the caller holds the wsi's pt lock */

void
delete_from_fdwsi(const struct lws_context *context, struct lws *wsi)
{
	struct lws_fd_slot *s, *done;

	if (!context->max_fds_unrelated_to_ulimit)
		return;

	/* slow fds handling: a wsi is only ever in its own thread's slots */

	for (s = lookup_slots(context, wsi->tsi, &done); s < done; s++)
		if (s->wsi == wsi) {
			s->fd = LWS_SOCK_INVALID;
			s->wsi = NULL;
		}
}

void
lws_plat_insert_socket_into_fds(struct lws_context *context, struct lws *wsi)
{
	struct lws_context_per_thread *pt = &context->pt[(int)wsi->tsi];

	if (context->event_loop_ops->io || context->event_loop_ops->io_parallel)
		_lws_event_loop_ops_io(wsi, LWS_EV_START | LWS_EV_READ);

	pt->fds[pt->fds_count++].revents = 0;
}

void
lws_plat_delete_socket_from_fds(struct lws_context *context,
						struct lws *wsi, int m)
{
	struct lws_context_per_thread *pt = &context->pt[(int)wsi->tsi];

	if (context->event_loop_ops->io || context->event_loop_ops->io_parallel)
		_lws_event_loop_ops_io(wsi,
				LWS_EV_STOP | LWS_EV_READ | LWS_EV_WRITE);

	pt->fds_count--;
}

int
lws_plat_change_pollfd(struct lws_context *context,
		      struct lws *wsi, struct lws_pollfd *pfd)
{
	return 0;
}
