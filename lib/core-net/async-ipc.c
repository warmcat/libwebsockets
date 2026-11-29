/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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

#include "private-lib-core.h"

#if defined(LWS_WITH_CLIENT)

#include <string.h>

struct lws_async_ipc_msg {
	lws_dll2_t              list;
	size_t                  len;
	uint8_t                 payload[1]; /* variable length */
};

struct lws_async_ipc {
	struct lws_context      *cx;
        lws_async_ipc_cb_t      cb;
        void                    *opaque;
	char                    uds_path[256];

	struct lws              *wsi;
	lws_dll2_owner_t        msg_queue;
	lws_sorted_usec_list_t  sul_timeout;	/* on tsi, with wsi */

	int                     tsi;	/* service thread of the connection */
	int                     connecting;
};

/*
 * Empty the queue of messages that will never be sent now
 */
static void
lws_async_ipc_drain_queue(struct lws_async_ipc *ipc)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&ipc->msg_queue)) {
		struct lws_async_ipc_msg *msg = lws_container_of(d, struct lws_async_ipc_msg, list);
		lws_dll2_remove(d);
		lws_free(msg);
	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * Stop pointing at the wsi, and stop the wsi pointing at us.
 *
 * We were given to the connection as i.userdata, so the wsi holds us as its
 * user_space and hands us to every callback for the whole of its life.  It
 * outlives our pointer to it (LWS_TO_KILL_ASYNC only schedules the close, and
 * the ipc may be destroyed from inside one of our own callbacks), so it must
 * be told to forget us before we can be freed.
 */
static void
lws_async_ipc_detach_wsi(struct lws_async_ipc *ipc, int kill_it)
{
	if (!ipc->wsi)
		return;

	lws_set_wsi_user(ipc->wsi, NULL);

	if (kill_it)
		lws_set_timeout(ipc->wsi, 1, LWS_TO_KILL_ASYNC);

	ipc->wsi = NULL;
	ipc->connecting = 0;
}

static void
lws_async_ipc_timeout_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_async_ipc *ipc = lws_container_of(sul, struct lws_async_ipc, sul_timeout);

	lwsl_err("lws_async_ipc: timeout waiting for IPC %s\n", ipc->uds_path);

	lws_async_ipc_drain_queue(ipc);

	/*
	 * Detach before the callback: it is entitled to destroy us, and the
	 * wsi must not be left holding us then
	 */
	lws_async_ipc_detach_wsi(ipc, 1);

	ipc->connecting = 0;

	if (ipc->cb) {
		struct lws_async_ipc_cb_args args = {
			.ipc = ipc,
			.state = LWS_ASYNC_IPC_STATE_TIMEOUT,
			.data = NULL,
			.len = 0,
			.opaque = ipc->opaque
		};
		ipc->cb(&args);
	}
}

static int
callback_async_ipc(struct lws *wsi, enum lws_callback_reasons reason,
		   void *user, void *in, size_t len)
{
	struct lws_async_ipc *ipc = (struct lws_async_ipc *)user;
	struct lws_async_ipc_cb_args args;

	if (ipc) {
		args.ipc        = ipc;
		args.data       = in;
		args.len        = len;
		args.opaque     = ipc->opaque;
	}

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("lws_async_ipc: connection error: %s\n", in ? (char *)in : "unknown");
		if (ipc) {
			lws_async_ipc_detach_wsi(ipc, 0);
			lws_sul_cancel(&ipc->sul_timeout);
			lws_async_ipc_drain_queue(ipc);

			if (ipc->cb) {
				args.state = LWS_ASYNC_IPC_STATE_ERROR;
				/* he may destroy the ipc from in here */
				ipc->cb(&args);

				return 0;
			}
		}
		break;

	case LWS_CALLBACK_RAW_CONNECTED:
	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		lwsl_notice("lws_async_ipc: RAW_CONNECTED / ESTABLISHED\n");
		if (ipc) {
			ipc->connecting = 0;
			lws_sul_schedule(ipc->cx, ipc->tsi, &ipc->sul_timeout, lws_async_ipc_timeout_cb, 5 * LWS_US_PER_SEC);
			lws_callback_on_writable(wsi);

			if (ipc->cb) {
				args.state = LWS_ASYNC_IPC_STATE_CONNECTED;
				args.data  = NULL;
				args.len   = 0;
				/* he may destroy the ipc from in here */
				ipc->cb(&args);

				return 0;
			}
		}
		break;

	case LWS_CALLBACK_RAW_WRITEABLE:
	case LWS_CALLBACK_CLIENT_WRITEABLE:
		lwsl_notice("lws_async_ipc: WRITEABLE (ipc=%p, msg_queue.head=%p)\n",
			    ipc, ipc ? lws_dll2_get_head(&ipc->msg_queue) : NULL);
		if (ipc && lws_dll2_get_head(&ipc->msg_queue)) {
			struct lws_async_ipc_msg *msg = lws_container_of(lws_dll2_get_head(
				&ipc->msg_queue), struct lws_async_ipc_msg, list);

			/* Pre-allocate buffer for LWS_PRE padding */
			uint8_t *buf = lws_malloc(LWS_PRE + msg->len, "async_ipc_tx");
			if (buf) {
				memcpy(buf + LWS_PRE, msg->payload, msg->len);
				int m = lws_write(wsi, buf + LWS_PRE, msg->len, LWS_WRITE_RAW);
				lws_free(buf);

				if (m < 0) {
					lwsl_err("lws_async_ipc: write failed\n");
					return -1;
				}

				lws_dll2_remove(&msg->list);
				lws_free(msg);

				/* Extend timeout on successful write, expecting a response soon */
				lws_sul_schedule(ipc->cx, ipc->tsi, &ipc->sul_timeout, lws_async_ipc_timeout_cb, 5 * LWS_US_PER_SEC);
			}

			if(!lws_dll2_is_empty(&ipc->msg_queue))
				lws_callback_on_writable(wsi);
		}
		break;

	case LWS_CALLBACK_RAW_RX:
	case LWS_CALLBACK_CLIENT_RECEIVE:
		lwsl_notice("lws_async_ipc: RX (%d bytes)\n", (int)len);
		if (ipc) {
			/* Got a response, clear timeout */
			lws_sul_cancel(&ipc->sul_timeout);
			if (ipc->cb) {
				args.state = LWS_ASYNC_IPC_STATE_RX;
				/* he may destroy the ipc from in here */
				ipc->cb(&args);

				return 0;
			}
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
	case LWS_CALLBACK_CLIENT_CLOSED:
		if (ipc) {
			lws_async_ipc_detach_wsi(ipc, 0);
			lws_sul_cancel(&ipc->sul_timeout);
		}
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

const struct lws_protocols lws_async_ipc_protocol = {
	"lws-async-ipc", callback_async_ipc, 0, 0, 0, NULL, 0
};

static int
lws_async_ipc_connect(struct lws_async_ipc *ipc)
{
	struct lws_client_connect_info i;

	if (ipc->wsi || ipc->connecting)
		return 0;

	memset(&i, 0, sizeof(i));
	i.context        = ipc->cx;
	i.address        = ipc->uds_path;
	i.port           = 0; /* indicates UDS */
	i.host           = i.address;
	i.origin         = i.address;
	i.method         = "RAW";
	i.protocol       = "lws-async-ipc";
	i.local_protocol_name = "lws-async-ipc";
	i.userdata       = ipc;
	i.vhost          = lws_get_vhost_by_name(ipc->cx, "default"); /* typically need a vhost */
	if (!i.vhost)
		i.vhost = lws_vhost_first(ipc->cx);

	/* Register the protocol if it's not already in the vhost */
	/* Actually, we should just use the context's internal logic, or register dynamically? */
	/* The cleanest way is to use a custom protocol array for the client connection. */

	/*
	 * The connection goes on the service thread asking for it, and its
	 * timeout must fire there too, since it closes it
	 */
	ipc->tsi = lws_pthread_self_to_tsi(ipc->cx);
	if (ipc->tsi < 0) {
		lwsl_cx_err(ipc->cx, "not called from a service thread");
		ipc->tsi = 0;
		return 1;
	}

	ipc->connecting = 1;
	lws_sul_schedule(ipc->cx, ipc->tsi, &ipc->sul_timeout, lws_async_ipc_timeout_cb, 5 * LWS_US_PER_SEC);

	ipc->wsi = lws_client_connect_via_info(&i);
	if (!ipc->wsi) {
		ipc->connecting = 0;
		lws_sul_cancel(&ipc->sul_timeout);
		return 1;
	}

	return 0;
}

LWS_VISIBLE LWS_EXTERN struct lws_async_ipc *
lws_async_ipc_create(const struct lws_async_ipc_info *info)
{
	struct lws_async_ipc *ipc = lws_zalloc(sizeof(*ipc), "async_ipc");
	if (!ipc)
		return NULL;

	ipc->cx          = info->cx;
	if (info->uds_path && info->uds_path[0] != '+')
		lws_snprintf(ipc->uds_path, sizeof(ipc->uds_path), "+%s", info->uds_path);
	else if (info->uds_path)
		lws_strncpy(ipc->uds_path, info->uds_path, sizeof(ipc->uds_path));
	ipc->cb          = info->cb;
	ipc->opaque      = info->opaque;

	return ipc;
}

LWS_VISIBLE LWS_EXTERN void
lws_async_ipc_destroy(struct lws_async_ipc **_ipc)
{
	struct lws_async_ipc *ipc = *_ipc;
	if (!ipc)
		return;

	*_ipc = NULL;

	/*
	 * The wsi is only scheduled to close, it is still in pt->fds[] and it
	 * still holds us as its user_space... take us away from it before we
	 * are freed, or its close callback arrives on freed memory
	 */
	lws_async_ipc_detach_wsi(ipc, 1);

	lws_sul_cancel(&ipc->sul_timeout);

	lws_async_ipc_drain_queue(ipc);

	if (ipc->cb) {
		struct lws_async_ipc_cb_args args = {
			.ipc    = ipc,
			.state  = LWS_ASYNC_IPC_STATE_DESTROYED,
			.data   = NULL,
			.len    = 0,
			.opaque = ipc->opaque
		};
		ipc->cb(&args);
	}

	lws_free(ipc);
}

LWS_VISIBLE LWS_EXTERN int
lws_async_ipc_queue_payload(struct lws_async_ipc *ipc,
			    const void *payload, size_t len)
{
	struct lws_async_ipc_msg *msg = lws_malloc(sizeof(*msg) + len, "async_ipc_msg");
	if (!msg)
		return 1;

	memset(msg, 0, sizeof(*msg));
	msg->len = len;
	memcpy(msg->payload, payload, len);

	lws_dll2_add_tail(&msg->list, &ipc->msg_queue);

	if (ipc->wsi)
		lws_callback_on_writable(ipc->wsi);
	else
		lws_async_ipc_connect(ipc);

	return 0;
}
#endif
