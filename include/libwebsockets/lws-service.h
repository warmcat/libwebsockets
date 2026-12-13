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

/** \defgroup service Built-in service loop entry
 *
 * ##Built-in service loop entry
 *
 * If you're not using libev / libuv, these apis are needed to enter the poll()
 * wait in lws and service any connections with pending events.
 */
///@{

/**
 * lws_service() - Service any pending websocket activity
 * \param context:	Websocket context
 * \param timeout_ms:	Set to 0; ignored; for backward compatibility
 *
 *	This function deals with any pending websocket traffic, for three
 *	kinds of event.  It handles these events on both server and client
 *	types of connection the same.
 *
 *	1) Accept new connections to our context's server
 *
 *	2) Call the receive callback for incoming frame data received by
 *	    server or client connections.
 *
 *  Since v3.2 internally the timeout wait is ignored, the lws scheduler is
 *  smart enough to stay asleep until an event is queued.
 *
 *  Returns >= 0 normally, and -1 when the app should leave its service loop
 *  and call lws_context_destroy(): either lws_default_loop_exit() was called
 *  (from a signal handler or any callback; that is the recommended way for an
 *  app that owns its loop to stop, on the poll loop and on an event library's
 *  internal loop alike), or the context is being destroyed.  On the default
 *  poll loop, -1 after a destroy that was deferred from inside a callback
 *  means it has already completed and the context pointer is invalid (set
 *  info.pcontext to have it NULLed), which is why calling
 *  lws_context_destroy() from a callback is not the recommended way to stop.
 *  On an event library's internal loop (eg, LWS_SERVER_OPTION_LIBUV), -1
 *  means the loop has exited because a destroy was started, by
 *  lws_default_loop_exit(), by lws' own signal handler on the loop or by
 *  lws_context_destroy() from a callback, and the app's call to
 *  lws_context_destroy() is what completes it.
 */
LWS_VISIBLE LWS_EXTERN int
lws_service(struct lws_context *context, int timeout_ms);

/**
 * lws_service_tsi() - Service any pending websocket activity
 *
 * \param context:	Websocket context
 * \param timeout_ms:	Set to 0; ignored; for backwards compatibility
 * \param tsi:		Thread service index, starting at 0
 *
 * Same as lws_service(), but for a specific thread service index.  Only needed
 * if you are spawning multiple service threads that operate on the same lws_context.
 */
LWS_VISIBLE LWS_EXTERN int
lws_service_tsi(struct lws_context *context, int timeout_ms, int tsi);

/**
 * lws_cancel_service_pt() - Cancel servicing of pending socket activity
 *				on one thread
 * \param wsi:	Cancel service on the thread this wsi is serviced by
 *
 * Same as lws_cancel_service(), but targets a single service thread, the one
 * the wsi belongs to.  You probably want to use lws_cancel_service() instead.
 */
LWS_VISIBLE LWS_EXTERN void
lws_cancel_service_pt(struct lws *wsi);

/**
 * lws_cancel_service() - Cancel wait for new pending socket activity
 * \param context:	Websocket context
 *
 * This function creates an immediate "synchronous interrupt" to the lws poll()
 * wait or event loop.  As soon as possible in the serialzed service sequencing,
 * a LWS_CALLBACK_EVENT_WAIT_CANCELLED callback is sent to every protocol on
 * every vhost.
 *
 * lws_cancel_service() may be called from another thread while the context
 * exists, and its effect will be immediately serialized.
 */
LWS_VISIBLE LWS_EXTERN void
lws_cancel_service(struct lws_context *context);

/**
 * lws_wsi_handoff_cb_t - called on a wsi's own service thread for it
 *
 * \param wsi:	the connection lws_wsi_handoff() was asked about
 * \param buf:	lws' copy of what was given to lws_wsi_handoff(), or NULL
 * \param len:	the length of the copy at buf
 *
 * It is called like any other callback about wsi, from the thread servicing
 * it, so it may use any lws api on wsi, eg, lws_callback_on_writable(),
 * lws_rx_flow_control() or lws_set_timeout(), or close it.  The copy at buf
 * is freed when it returns.
 */
typedef void (*lws_wsi_handoff_cb_t)(struct lws *wsi, void *buf, size_t len);

/**
 * lws_wsi_handoff() - have the thread servicing wsi call back about it
 *
 * \param wsi:	the connection, which may be serviced by another thread
 * \param cb:	called on wsi's own service thread with wsi and the copy
 * \param buf:	NULL, or what to copy for cb, eg, a small struct
 * \param len:	the length of buf, or 0
 *
 * Most lws apis may only be used on a wsi from the thread servicing it: eg,
 * with LWS_MAX_SMP > 1, connections are spread over service threads, so a
 * callback about a wsi on one thread may not call lws_callback_on_writable()
 * on its partner, which another thread may be servicing.  Instead it hands
 * the work to that thread with lws_wsi_handoff(), which may be called from
 * any thread, service thread or not, in any build.
 *
 * lws copies buf, and has wsi's service thread call cb(wsi, copy, len) soon,
 * waking it if it is waiting.  Handoffs for the same wsi are called back in
 * the order they were made.  cb is never called from inside this call, even
 * when we are on wsi's own thread.  If wsi starts to close first, cb is not
 * called at all, so cb never sees a closing or freed wsi.
 *
 * The caller must know wsi is not freed during the call.  The usual way is
 * a list of wsi protected by a mutex: the wsi is added to it in, eg,
 * LWS_CALLBACK_ESTABLISHED and removed in LWS_CALLBACK_CLOSED, both under
 * the mutex, and the other thread calls lws_wsi_handoff() holding it.  That
 * is safe, since lws_wsi_handoff() takes no lock that lws holds while
 * calling back.  A pointer in buf to something of your own must still be
 * valid when cb is called.
 *
 * A service thread only has room for LWS_WSI_HANDOFF_MAX_QUEUED bytes of
 * these waiting for it, copies and lws' overhead for each, so a producer
 * faster than the thread, eg, one handing it each datagram a peer sends,
 * can't queue memory without limit: past it, the handoff is refused until
 * the thread catches up.
 *
 * Returns 0 if cb will be called (unless wsi starts to close first), or
 * nonzero if it will not, eg, out of memory, the thread already has as much
 * waiting as it may, or the context is going down.
 */
LWS_VISIBLE LWS_EXTERN int
lws_wsi_handoff(struct lws *wsi, lws_wsi_handoff_cb_t cb, const void *buf,
		size_t len);

#if !defined(LWS_WSI_HANDOFF_MAX_QUEUED)
/**< what lws_wsi_handoff()s may have waiting for one service thread */
#define LWS_WSI_HANDOFF_MAX_QUEUED	(4u * 1024u * 1024u)
#endif

/**
 * lws_service_wake_fd() - the fd that wakes a service thread
 * \param context:	Websocket context
 * \param tsi:		thread service index
 *
 * lws_cancel_service() and lws_cancel_service_pt() wake a service thread by
 * making this fd readable.  They are how another thread hands work to the
 * service thread: an async worker's finished file read, a message for smd,
 * and the app's own wakes all arrive this way.  lws' own event loops watch
 * it; an embedder running its own loop around lws_service_fd() must poll it
 * for POLLIN as well, and pass it to lws_service_fd_tsi() when it is
 * readable, or that work is never picked up.  It is not announced by
 * LWS_CALLBACK_ADD_POLL_FD, since it belongs to no vhost.
 *
 * Returns LWS_SOCK_INVALID when the thread has no such fd, because the
 * platform or event library wakes it some other way.
 */
LWS_VISIBLE LWS_EXTERN lws_sockfd_type
lws_service_wake_fd(struct lws_context *context, int tsi);

/**
 * lws_service_work_outstanding() - work out on other threads, not back yet
 * \param context:	Websocket context
 *
 * Returns how many jobs lws has handed to its async worker threads
 * (LWS_WITH_ASYNC_QUEUE: the file server's reads, tls accepts) whose result
 * a service thread has not picked up yet: queued, being worked on, or done
 * with the service thread's wake fd (lws_service_wake_fd()) signalled.
 * Always 0 in a build without the queue.
 *
 * A connection waiting on one has nothing to say at its transport until it
 * is back.  An embedder that steps lws deterministically, rather than
 * waiting in poll(), can use it to know there is still something to wait
 * for on the wake fd.  It is a snapshot: a job may be handed out or come
 * back as soon as it returns.
 */
LWS_VISIBLE LWS_EXTERN int
lws_service_work_outstanding(struct lws_context *context);

/**
 * lws_service_fd() - Service polled socket with something waiting
 * \param context:	Websocket context
 * \param pollfd:	The pollfd entry describing the socket fd and which events
 *		happened
 *
 * This function takes a pollfd that has POLLIN or POLLOUT activity and
 * services it according to the state of the associated
 * struct lws.
 *
 * The one call deals with all "service" that might happen on a socket
 * including listen accepts, http files as well as websocket protocol.
 *
 * If a pollfd says it has something, you can just pass it to
 * lws_service_fd() whether it is a socket handled by lws or not.
 * If it sees it is a lws socket, the traffic will be handled and
 * pollfd->revents will be zeroed now.
 *
 * If the socket is foreign to lws, it leaves revents alone.  So you can
 * see if you should service yourself by checking the pollfd revents
 * after letting lws try to service it.
 *
 * lws before v3.2 allowed pollfd to be NULL, to indicate that background
 * periodic processing should be done.  Since v3.2, lws schedules any items
 * that need handling in the future using lws_sul and NULL is no longer valid.
 */
LWS_VISIBLE LWS_EXTERN int
lws_service_fd(struct lws_context *context, struct lws_pollfd *pollfd);

/**
 * lws_service_fd_tsi() - Service polled socket in specific service thread
 * \param context:	Websocket context
 * \param pollfd:	The pollfd entry describing the socket fd and which events
 *		happened.
 * \param tsi: thread service index
 *
 * Same as lws_service_fd() but used with multiple service threads
 */
LWS_VISIBLE LWS_EXTERN int
lws_service_fd_tsi(struct lws_context *context, struct lws_pollfd *pollfd,
		   int tsi);

/**
 * lws_service_adjust_timeout() - Check for any connection needing forced service
 * \param context:	Websocket context
 * \param timeout_ms:	The original poll timeout value.  You can just set this
 *			to 1 if you don't really have a poll timeout.
 * \param tsi: thread service index
 *
 * Under some conditions connections may need service even though there is no
 * pending network action on them, this is "forced service".  For default
 * poll() and libuv / libev, the library takes care of calling this and
 * dealing with it for you.  But for external poll() integration, you need
 * access to the apis.
 *
 * If anybody needs "forced service", returned timeout is zero.  In that case,
 * you can call lws_service_tsi() with a timeout of -1 to only service
 * guys who need forced service.
 *
 * Otherwise it returns timeout_ms, or less if an lws timer is due sooner: the
 * ms until it is due, rounded up, so it is at least 1.  A timer that is not
 * due yet does not make it return zero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_service_adjust_timeout(struct lws_context *context, int timeout_ms, int tsi);

/**
 * lws_service_set_now() - the time is this, for an embedder running its own loop
 * \param context:	lws context
 * \param tsi:		thread service index
 * \param now_us:	the monotonic time, in the same units as lws_now_usecs()
 * \param now_wall:	the wall time, seconds since 1970
 *
 * Time is an input to lws' protocol half (READMEs/README.sans-io-split.md,
 * "Time"): what it decides by the clock, the timers it schedules and the
 * times it writes are taken from here once this has been called for the
 * service thread, instead of from the platform's clock, and stay at what
 * was given until the next call.  So an embedder that is the event loop
 * (the sansIO harness, a replay of recorded traffic) says what the time is
 * before each thing it hands lws, and the same inputs at the same times give
 * the same outputs.
 *
 * It also runs the timers due by now_us, as lws' own loops do on waking, and
 * returns the time from now_us until the next one is due, or 0 when none
 * is scheduled.
 *
 * Time only moves forwards: a now_us earlier than the last is taken as the
 * last.
 *
 * Once given, it is the thread's time for lws' own loops too: lws_service()
 * and the event libs run the timers due by it, not by the platform's clock.
 * It does not move by itself, so a thread that goes on serving with
 * lws_service() after this must keep giving the time, or no more timers
 * fall due.  A test may serve with lws_service() on the platform's clock,
 * then stop and give the time itself from there (api-test-dht-clock).
 */
LWS_VISIBLE LWS_EXTERN lws_usec_t
lws_service_set_now(struct lws_context *context, int tsi, lws_usec_t now_us,
		    time_t now_wall);

/* Backwards compatibility */
#define lws_plat_service_tsi lws_service_tsi

LWS_VISIBLE LWS_EXTERN int
lws_handle_POLLOUT_event(struct lws *wsi, struct lws_pollfd *pollfd);

///@}

/*! \defgroup uv libuv helpers
 *
 * ##libuv helpers
 *
 * APIs specific to libuv event loop itegration
 */
///@{
#if defined(LWS_WITH_LIBUV) && defined(UV_ERRNO_MAP)

/*
 * Any direct libuv allocations in lws protocol handlers must participate in the
 * lws reference counting scheme.  Two apis are provided:
 *
 * - lws_libuv_static_refcount_add(handle, context, tsi) to mark the handle with
 *  a pointer to the context and increment the global uv object counter
 *
 * - lws_libuv_static_refcount_del() which should be used as the close callback
 *   for your own libuv objects declared in the protocol scope.
 *
 * Using the apis allows lws to detach itself from a libuv loop completely
 * cleanly and at the moment all of its libuv objects have completed close.
 */

LWS_VISIBLE LWS_EXTERN uv_loop_t *
lws_uv_getloop(struct lws_context *context, int tsi);

LWS_VISIBLE LWS_EXTERN void
lws_libuv_static_refcount_add(uv_handle_t *, struct lws_context *context,
				int tsi);

LWS_VISIBLE LWS_EXTERN void
lws_libuv_static_refcount_del(uv_handle_t *);

#endif /* LWS_WITH_LIBUV */

#if defined(LWS_PLAT_FREERTOS)
#define lws_libuv_static_refcount_add(_a, _b, _c)
#define lws_libuv_static_refcount_del NULL
#endif
///@}
