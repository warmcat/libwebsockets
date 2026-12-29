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
 */

#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "private-lib-core.h"
#include <unistd.h>
#include <sys/types.h>
#include <pwd.h>
#include <grp.h>
#include <stdlib.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/ioctl.h>

#if defined(__linux__)
#include <sys/stat.h>
#endif

#if defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/resource.h>
#include <sys/wait.h>
#endif

/*
 * Only his stdin is still open.  That's the pipe we write to him on: while
 * we have nothing to write, the event loop isn't asked about it at all.
 * poll() and glib still say when the far end went away, but libuv for one
 * never does, so his stdin closing can't be what tells us he has gone (in
 * pty mode it's the one we read him on, and does).
 */

static int
lws_spawn_only_stdin_open(const struct lws_spawn_piped *lsp)
{
	return !lsp->info.pty_mode && lsp->stdwsi[LWS_STDIN] &&
	       !lsp->stdwsi[LWS_STDOUT] && !lsp->stdwsi[LWS_STDERR];
}

void
lws_spawn_sul_reap(struct lws_sorted_usec_list *sul)
{
	struct lws_spawn_piped *lsp = lws_container_of(sul,
					struct lws_spawn_piped, sul_reap);

	lwsl_info("%s: reaping spawn after last stdpipe, tries left %d\n",
		    __func__, lsp->reap_retry_budget);
	if (lws_spawn_reap(lsp))
		return;

	if (!lsp->ungraceful && lsp->pipes_alive) {
		if (lws_spawn_only_stdin_open(lsp))
			/*
			 * He closed what he writes to us on, but his stdin
			 * can't tell us when he goes: look for him, for as
			 * long as his timeout lets him run.  Once he has gone,
			 * lws_spawn_reap() closes his stdin, and that brings us
			 * back to finish.
			 */
			lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
					 &lsp->sul_reap, lws_spawn_sul_reap,
					 250 * LWS_US_PER_MS);

		/* otherwise, the other pipes closing bring us back */
		return;
	}

	if (--lsp->reap_retry_budget > 0) {
		/*
		 * If the stdwsi are already gone (why we are here), there will
		 * be no more pipe close events to call lws_spawn_reap()... come
		 * back and look at him ourselves.
		 */
		lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
				 &lsp->sul_reap, lws_spawn_sul_reap,
				 250 * LWS_US_PER_MS);

		return;
	}

	if (!lsp->ungraceful) {
		/*
		 * Out of patience... kill him once, and allow one bounded
		 * second round of retries for him to become reapable
		 */

		lwsl_err("%s: Unable to reap lsp %p, killing\n", __func__, lsp);

		lsp->we_killed_him_timeout = 1;
		lws_spawn_piped_kill_child_process(lsp); /* sets ungraceful */
		lsp->reap_retry_budget = 20;

		lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
				 &lsp->sul_reap, lws_spawn_sul_reap,
				 250 * LWS_US_PER_MS);

		return;
	}

	/*
	 * We killed him and he is still not reapable.  Stop chasing him: the
	 * budget is deliberately not restored again, since we must not sit here
	 * forever signalling a pid the kernel is free to have handed to
	 * somebody else.  Complete the reap ourselves with an "unknown" status,
	 * so the owner gets his callback exactly once and the lsp is destroyed.
	 */

	lwsl_err("%s: lsp %p unreapable after kill, completing anyway\n",
		 __func__, lsp);

	lsp->reaped = lws_now_usecs();
	lsp->si.si_code = 0;
	lsp->si.si_status = -1;

	lws_spawn_reap(lsp);
}

void
lws_spawn_timeout(struct lws_sorted_usec_list *sul)
{
	struct lws_spawn_piped *lsp = lws_container_of(sul,
					struct lws_spawn_piped, sul);

	if (lsp->reaped) {
		/*
		 * He was collected already: this is the grace for his stdio
		 * to drain running out, something he started holding it say.
		 * There's nobody to kill, and whether it was us that killed
		 * him is already noted: we only stop waiting for his pipes.
		 */
		lwsl_notice("%s: spawn's stdio still open after he went\n",
			    __func__);
		lsp->ungraceful = 1;
	} else {
		lwsl_warn("%s: spawn exceeded timeout, killing\n", __func__);

		/* so the reap_cb can tell this apart from him going on his own */
		lsp->we_killed_him_timeout = 1;

		lws_spawn_piped_kill_child_process(lsp);
	}

	/*
	 * We aren't waiting for his stdio to drain any more.  If it doesn't
	 * close, something he started holding it say, nothing else would come
	 * back to finish him off: look for him ourselves, with the budget the
	 * reap has for a child that won't go.
	 */
	lsp->reap_retry_budget = 20;
	lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi, &lsp->sul_reap,
			 lws_spawn_sul_reap, 1);
}

static struct lws *
lws_create_stdwsi(struct lws_context *context, int tsi,
		     const struct lws_role_ops *ops)
{
	struct lws *new_wsi;

	if(lws_dll2_is_empty(&context->vhost_list_owner))
		return NULL;

	/* lws_spawn_piped() made sure the pt's fds table has room for us */

	lws_context_lock(context, __func__);
	new_wsi = __lws_wsi_create_with_role(context, tsi, ops, NULL);
	lws_context_unlock(context);
	if (new_wsi == NULL) {
		lwsl_err("Out of memory for new connection\n");
		return NULL;
	}

	new_wsi->rxflow_change_to = LWS_RXFLOW_ALLOW;

	/* initialize the instance struct */

	lws_wsi_event_role(new_wsi, LWS_WSIEV_ADOPTED, ops);


	/*
	 * these can only be set once the protocol is known
	 * we set an unestablished connection's protocol pointer
	 * to the start of the defauly vhost supported list, so it can look
	 * for matching ones during the handshake
	 */

	new_wsi->user_space = NULL;

	return new_wsi;
}

/*
 * A child whose lws_spawn_piped was destroyed before he was collected: the
 * owner's transaction ended early (a cgi whose client went away), or the
 * owner is going.  He has been sent SIGTERM; nothing else in the process
 * knows his pid any more, so we keep it here, poll for him and, if he is
 * still there after LWS_SPAWN_ORPHAN_GRACE_US, SIGKILL his process group.
 *
 * Until we collect him his pid, and the id of the process group he leads,
 * cannot be anybody else's, so signalling them is safe for as long as our
 * waitpid() on him answers 0.  Once it tells us he is gone, or that he is
 * not our child any more (ECHILD: a waitpid(-1) elsewhere took him), we
 * forget him at once and never signal him again.
 */

#define LWS_SPAWN_ORPHAN_GRACE_US	(3 * LWS_US_PER_SEC)
#define LWS_SPAWN_ORPHAN_POLL_US	(250 * LWS_US_PER_MS)
/* a cgroup that won't empty after its processes were killed is given up on */
#define LWS_SPAWN_CGROUP_GIVEUP_US	(60 * LWS_US_PER_SEC)

typedef struct lws_spawn_orphan {
	lws_dll2_t		list;
	lws_usec_t		since;
	pid_t			pid;
	uint8_t			killed;
#if defined(__linux__)
	lws_usec_t		cgroup_killed; /* when its cgroup was last killed */
	char			cgroup_path[256];
#endif
} lws_spawn_orphan_t;

#if defined(__linux__)

/*
 * Whatever is left running in a child's cgroup is killed: a server it
 * started and never waited for, say.  cgroup.kill takes the whole cgroup at
 * once (cgroup2, 5.14 on), but a threaded cgroup can't be killed that way,
 * so its threads are read and each one's process killed, again until the
 * list is empty, since the list is reread from the start each time and a
 * process that forked meanwhile would be missed otherwise.
 */

static void
lws_spawn_cgroup_kill(const char *cgroup_path)
{
	char path[300], buf[4096];
	int fd, n, rounds = 8;

	lws_snprintf(path, sizeof(path), "%s/cgroup.kill", cgroup_path);
	fd = lws_open(path, LWS_O_WRONLY);
	if (fd >= 0) {
		n = (int)write(fd, "1", 1);
		close(fd);
		if (n == 1)
			return;
	}

	lws_snprintf(path, sizeof(path), "%s/cgroup.threads", cgroup_path);
	fd = lws_open(path, LWS_O_RDONLY);
	if (fd < 0)
		return;

	do {
		char *p = buf, *e;
		int any = 0;

		if (lseek(fd, 0, SEEK_SET) < 0)
			break;
		n = (int)read(fd, buf, sizeof(buf) - 1);
		if (n <= 0)
			break;
		buf[n] = '\0';

		while (p < buf + n) {
			pid_t pid = (pid_t)strtol(p, &e, 10);

			if (e == p)
				break;
			if (pid > 0 && !kill(pid, SIGKILL))
				any = 1;
			p = e;
			while (*p == '\n')
				p++;
		}

		if (!any)
			break;
	} while (--rounds);

	close(fd);
}

#endif

/*
 * 1 if he is gone (and, if he had one, his cgroup removed), else 0.  An
 * orphan with no pid is only a cgroup, left busy by what its child left
 * running: that was killed, and the dir goes once they have gone.
 */

static int
lws_spawn_orphan_collect(lws_spawn_orphan_t *o)
{
	int status, n;

#if defined(__linux__)
	if (o->pid <= 0)
		return !rmdir(o->cgroup_path) || errno == ENOENT;
#endif

	n = waitpid(o->pid, &status, WNOHANG);
	if (!n || (n < 0 && errno == EINTR))
		return 0;

	lwsl_info("%s: orphan %d %s\n", __func__, (int)o->pid,
		  n > 0 ? "collected" : "was collected elsewhere");

#if defined(__linux__)
	if (o->cgroup_path[0] && rmdir(o->cgroup_path)) {
		if (errno != EBUSY) {
			lwsl_warn("%s: unable to rmdir cgroup %s, errno %d\n",
				  __func__, o->cgroup_path, errno);
			return 1;
		}

		/* he left something running in it: it goes, and the dir after */
		lwsl_notice("%s: orphan %d left processes in %s, killing them\n",
			    __func__, (int)o->pid, o->cgroup_path);
		lws_spawn_cgroup_kill(o->cgroup_path);
		o->pid		= 0;
		o->killed	= 1;
		o->since	= lws_now_usecs();
		o->cgroup_killed = o->since;

		return 0;
	}
#endif

	return 1;
}

static void
lws_spawn_orphan_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_context_per_thread *pt = lws_container_of(sul,
			struct lws_context_per_thread, sul_spawn_orphans);
	lws_usec_t now = lws_now_usecs();

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&pt->spawn_orphans)) {
		lws_spawn_orphan_t *o = lws_container_of(d,
					lws_spawn_orphan_t, list);

		if (lws_spawn_orphan_collect(o)) {
			lws_dll2_remove(&o->list);
			lws_free(o);
			continue;
		}

#if defined(__linux__)
		if (o->pid <= 0) {
			/* only a cgroup: what's in it was killed, it should empty */
			if (now - o->since > LWS_SPAWN_CGROUP_GIVEUP_US) {
				lwsl_warn("%s: cgroup %s still busy, giving up\n",
					  __func__, o->cgroup_path);
				lws_dll2_remove(&o->list);
				lws_free(o);
				continue;
			}
			if (now - o->cgroup_killed > LWS_SPAWN_ORPHAN_GRACE_US) {
				/* something forked meanwhile, perhaps */
				lws_spawn_cgroup_kill(o->cgroup_path);
				o->cgroup_killed = now;
			}
			continue;
		}
#endif

		/* still ours, so still safe to signal */

		if (!o->killed && now - o->since > LWS_SPAWN_ORPHAN_GRACE_US) {
			lwsl_notice("%s: orphan %d outlived SIGTERM, SIGKILL\n",
				    __func__, (int)o->pid);
			if (kill(-o->pid, SIGKILL))
				kill(o->pid, SIGKILL);
			o->killed = 1;
		}
	} lws_end_foreach_dll_safe(d, d1);

	if (lws_dll2_count(&pt->spawn_orphans))
		lws_sul_schedule(pt->context, (int)pt->tid,
				 &pt->sul_spawn_orphans, lws_spawn_orphan_cb,
				 LWS_SPAWN_ORPHAN_POLL_US);
}

/*
 * lsp is being destroyed, but his child has not been collected: make sure he
 * has been told to go, and keep chasing him after the lsp is gone
 */

static void
lws_spawn_orphan_adopt(struct lws_spawn_piped *lsp)
{
	struct lws_context *cx = lsp->info.vh->context;
	struct lws_context_per_thread *pt = &cx->pt[(int)lsp->info.tsi];
	lws_spawn_orphan_t *o;

	if (!lsp->ungraceful)
		/* nobody asked him to go yet */
		lws_spawn_piped_kill_child_process(lsp);

	/* that may have been enough for him to be collected */
	if (lsp->reaped || lsp->child_pid <= 0)
		return;

	o = lws_zalloc(sizeof(*o), __func__);
	if (!o) {
		/* the best we can still do for him */
		if (kill(-lsp->child_pid, SIGKILL))
			kill(lsp->child_pid, SIGKILL);
		return;
	}

	o->pid = lsp->child_pid;
	o->since = lws_now_usecs();
#if defined(__linux__)
	lws_strncpy(o->cgroup_path, lsp->cgroup_path, sizeof(o->cgroup_path));
#endif

	lwsl_info("%s: chasing orphan %d\n", __func__, (int)o->pid);

	lws_dll2_add_tail(&o->list, &pt->spawn_orphans);
	if (!lws_dll2_owner(&pt->sul_spawn_orphans.list))
		lws_sul_schedule(cx, (int)lsp->info.tsi,
				 &pt->sul_spawn_orphans, lws_spawn_orphan_cb,
				 LWS_SPAWN_ORPHAN_POLL_US);
}

#if defined(__linux__)

/*
 * The child was collected but his cgroup is still busy with what he left
 * running: that's been killed, and the dir is chased from the orphan list
 * until they have gone and it can be removed
 */

static void
lws_spawn_cgroup_orphan(struct lws_spawn_piped *lsp)
{
	struct lws_context *cx = lsp->info.vh->context;
	struct lws_context_per_thread *pt = &cx->pt[(int)lsp->info.tsi];
	lws_spawn_orphan_t *o;

	o = lws_zalloc(sizeof(*o), __func__);
	if (!o)
		return;

	o->since	= lws_now_usecs();
	o->cgroup_killed = o->since;
	o->killed	= 1;
	lws_strncpy(o->cgroup_path, lsp->cgroup_path, sizeof(o->cgroup_path));

	lws_dll2_add_tail(&o->list, &pt->spawn_orphans);
	if (!lws_dll2_owner(&pt->sul_spawn_orphans.list))
		lws_sul_schedule(cx, (int)lsp->info.tsi,
				 &pt->sul_spawn_orphans, lws_spawn_orphan_cb,
				 LWS_SPAWN_ORPHAN_POLL_US);
}

#endif

/*
 * The pt is going: whatever orphans are left are SIGKILLed, and given a
 * moment to be collected so they don't stay on as zombies for the rest of
 * the process' life
 */

void
lws_spawn_orphans_destroy(struct lws_context_per_thread *pt)
{
	int tries = 100;

	lws_sul_cancel(&pt->sul_spawn_orphans);

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&pt->spawn_orphans)) {
		lws_spawn_orphan_t *o = lws_container_of(d,
					lws_spawn_orphan_t, list);

		if (!o->killed && !waitpid(o->pid, NULL, WNOHANG)) {
			/* not collected, so still ours to signal */
			if (kill(-o->pid, SIGKILL))
				kill(o->pid, SIGKILL);
			o->killed = 1;
		}
	} lws_end_foreach_dll(d);

	while (lws_dll2_count(&pt->spawn_orphans)) {
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&pt->spawn_orphans)) {
			lws_spawn_orphan_t *o = lws_container_of(d,
					lws_spawn_orphan_t, list);

			/* out of patience, he is left to whoever inherits him */
			if (!tries || lws_spawn_orphan_collect(o)) {
				lws_dll2_remove(&o->list);
				lws_free(o);
			}
		} lws_end_foreach_dll_safe(d, d1);

		if (tries) {
			tries--;
			if (lws_dll2_count(&pt->spawn_orphans))
				usleep(1000);
		}
	}
}

void
lws_spawn_piped_destroy(struct lws_spawn_piped **_lsp)
{
	struct lws_spawn_piped *lsp = *_lsp;
	int n;

	if (!lsp)
		return;

	/*
	 * Take the caller's pointer away and mark us underway, so a
	 * re-entrant destroy attempt (eg, via PROTOCOL_DESTROY completing a
	 * deferred vhost destruction inside the stdwsi closes below) sees it
	 * cleared and leaves the outer call to finish and free lsp
	 */
	*_lsp = NULL;

	if (lsp->destroying)
		return;

	/* its stdwsi and timers are on info.tsi */
	lws_service_assert_loop_thread(lsp->info.vh->context, lsp->info.tsi);

	lsp->destroying = 1;

	lws_dll2_remove(&lsp->dll);

	/*
	 * Nothing will be left to collect him once the lsp is gone: if he has
	 * not been, hand him on (G-100).  Before the cancels below, since a
	 * kill that collects him schedules the lsp's sul.
	 */
	if (lsp->child_pid > 0 && !lsp->reaped)
		lws_spawn_orphan_adopt(lsp);

	lws_sul_cancel(&lsp->sul);
	lws_sul_cancel(&lsp->sul_reap);
	lws_sul_cancel(&lsp->sul_mem);

	for (n = 0; n < 3; n++) {
#if 0
		if (lsp->pipe_fds[n][!!(n == 0)] == 0)
			lwsl_err("ZERO FD IN CGI CLOSE");

		if (lsp->pipe_fds[n][!!(n == 0)] >= 0) {
			close(lsp->pipe_fds[n][!!(n == 0)]);
			lsp->pipe_fds[n][!!(n == 0)] = LWS_SOCK_INVALID;
		}
#endif
		if (lsp->stdwsi[n]) {
			/*
			 * It closes after we and maybe our owner have gone:
			 * it no longer leads to the owner's state
			 */
			lws_set_opaque_user_data(lsp->stdwsi[n], NULL);
			lws_set_timeout(lsp->stdwsi[n], 1, LWS_TO_KILL_ASYNC);
			lsp->stdwsi[n] = NULL;
		}
	}

	lws_free(lsp);
}

/*
 * The child was collected, by us, or by a waitpid() elsewhere that knew his
 * pid: note how he went, the first time.  status NULL is collected with no
 * word to us of how.  From now on his pid, and the id of the process group
 * he led, may be anybody's: nothing may signal or wait on them any more.
 */
void
lws_spawn_note_reaped(struct lws_spawn_piped *lsp, const int *status)
{
	int st;

	if (lsp->reaped)
		return;

	memset(&lsp->si, 0, sizeof(lsp->si));

	/*
	 * glibc before 2.11 has <stdlib.h> define the W*() macros so they
	 * assign their argument to a union member of its type, which fails
	 * for a const one: give them a copy
	 */
	st = status ? *status : 0;

	if (!status) {
		lsp->si.si_code = 0;
		lsp->si.si_status = -1;
	} else if (WIFEXITED(st)) {
		lsp->si.si_code = 1;
		lsp->si.si_status = WEXITSTATUS(st);
	} else {
		/*
		 * He was killed by a signal (perhaps by us, on timeout)...
		 * report it the way a shell does, so it can never be mistaken
		 * for a clean exit 0
		 */
		lsp->si.si_code = 0;
		lsp->si.si_status = WIFSIGNALED(st) ?
					128 + WTERMSIG(st) : -1;
	}

	/* mark the earliest time we knew he had gone */
	lsp->reaped = lws_now_usecs();

	/*
	 * Switch the timeout to restrict the amount of grace time to drain
	 * stdwsi
	 */

	lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi, &lsp->sul,
			 lws_spawn_timeout, 5 * LWS_US_PER_SEC);
}

int
lws_spawn_reap(struct lws_spawn_piped *lsp)
{
	void *opaque = lsp->info.opaque;
	lsp_cb_t cb = lsp->info.reap_cb;
	lws_spawn_resource_us_t res;
	struct rusage ru;
	siginfo_t si;
	int n, status;

	/* an owner may take the pid away once he noted the child went */
	if (lsp->child_pid < 1 && !lsp->reaped)
		return 0;

	/*
	 * Check if he exited, but do not finalize the reap yet.
	 *
	 * wait4() consumes the zombie, so it can only tell us he went once...
	 * lsp->reaped latches that, and lsp->si / lsp->res hold what we learned
	 * about him, since we may come back here several times afterwards
	 * waiting for the stdwsi to drain.
	 */

	if (!lsp->reaped) {
		memset(&ru, 0, sizeof(ru));

		n = wait4(lsp->child_pid, &status, WNOHANG, &ru);
		if (!n)
			return 0; /* he is still running */

		if (n < 0 && errno != ECHILD) {
			lwsl_info("%s: wait4 child %d failed (errno %d)\n",
				  __func__, lsp->child_pid, errno);

			return 0;
		}

		/* there's no more tree to measure */
		lws_sul_cancel(&lsp->sul_mem);

		if (n > 0) {
			uint64_t maxrss = (uint64_t)ru.ru_maxrss;

			lws_spawn_note_reaped(lsp, &status);

			lsp->res.us_cpu_user = ((uint64_t)ru.ru_utime.tv_sec *
					LWS_US_PER_SEC) +
					(uint64_t)ru.ru_utime.tv_usec;
			lsp->res.us_cpu_sys = ((uint64_t)ru.ru_stime.tv_sec *
					LWS_US_PER_SEC) +
					(uint64_t)ru.ru_stime.tv_usec;

			/*
			 * ru_maxrss is the peak of the biggest single process
			 * that was waited for.  It's in bytes on Apple and in
			 * KiB everywhere else.  What we sampled of the whole
			 * tree while it ran can only be more, but may have
			 * missed a short peak.
			 */
#if !defined(__APPLE__)
			maxrss *= 1024;
#endif
			if (maxrss > lsp->res.peak_mem_rss)
				lsp->res.peak_mem_rss = maxrss;
		} else {
			/*
			 * ECHILD: he is not our child any more, ie, somebody
			 * else already reaped him (our own kill path, or a
			 * waitpid(-1) elsewhere in the process).  He is
			 * definitively gone; we have no status or resource
			 * usage for him, but we must still complete the reap
			 * exactly once, or the lsp is never destroyed and the
			 * owner never learns his helper died.
			 */
			lwsl_info("%s: child %d was reaped elsewhere\n",
				  __func__, lsp->child_pid);

			lws_spawn_note_reaped(lsp, NULL);
		}
	}

	/*
	 * Stage finalizing our reaction to the process going down until the
	 * stdwsi flushed whatever is in flight and all noticed they were
	 * closed.  For that reason, each stdwsi close must call lws_spawn_reap
	 * to check if that was the last one and we can proceed with the reap.
	 */

	if (!lsp->ungraceful && lsp->pipes_alive) {
		lwsl_info("%s: %d stdwsi alive, not reaping\n", __func__,
				lsp->pipes_alive);

		if (lws_spawn_only_stdin_open(lsp))
			/*
			 * He has gone, so there's nobody to read his stdin,
			 * and it may never tell us so itself.  Its close, and
			 * the owner telling us about it, completes the reap.
			 */
			lws_wsi_close(lsp->stdwsi[LWS_STDIN], LWS_TO_KILL_ASYNC);

		return 0;
	}

	/* we reached the reap point, no need for timeout wait */

	lws_sul_cancel(&lsp->sul);

#if defined(__linux__)
	if (lsp->cgroup_path[0]) {
		uint64_t cu, cs, ok;

		/*
		 * The cgroup's cpu time is everything that ran in it, also
		 * whatever the child left running that nobody waited for
		 */
		if (!lws_spawn_cgroup_cpu(lsp, &cu, &cs) &&
		    cu + cs > lsp->res.us_cpu_user + lsp->res.us_cpu_sys) {
			lsp->res.us_cpu_user = cu;
			lsp->res.us_cpu_sys = cs;
		}

		/* and whether the OOM killer took any of it, before the dir goes */
		if (!lws_spawn_cgroup_oom_kills(lsp, &ok))
			lsp->res.oom_kills = ok;

		/*
		 * The child has been reaped, we can remove the cgroup dir.
		 * That only works if the cgroup is empty: when he left
		 * something running in it, a server never waited for, say,
		 * that goes too, nothing of a step outlives it, and the dir
		 * is chased until they have gone.
		 */
		if (!rmdir(lsp->cgroup_path))
			lwsl_info("%s: reaped cgroup %s\n", __func__, lsp->cgroup_path);
		else if (errno == EBUSY) {
			/*
			 * (info.exec_array is the caller's, and may be long
			 * gone by now: only the pid is ours to name him by)
			 */
			lwsl_notice("%s: child %d left processes in cgroup %s, "
				    "killing them\n", __func__,
				    (int)lsp->child_pid, lsp->cgroup_path);
			lws_spawn_cgroup_kill(lsp->cgroup_path);
			lws_spawn_cgroup_orphan(lsp);
		} else
			lwsl_warn("%s: unable to rmdir cgroup %s, errno %d\n",
				  __func__, lsp->cgroup_path, errno);
	}
#endif

	/*
	 * All the stdwsi went down, nothing more is coming... it's over.
	 * He was already collected above, when we first saw him go.
	 */

	lwsl_info("%s: process %d exit status %d\n", __func__,
		  (int)lsp->child_pid, lsp->si.si_status);

	lsp->child_pid		= -1;
	si			= lsp->si;
	res			= lsp->res;
	if (lsp->info.res)
		*lsp->info.res	= res;
	n			= lsp->we_killed_him_timeout |
					(lsp->we_killed_him_spew << 1);

	/* destroy the lsp itself first (it's freed and plsp set NULL */

	if (lsp->info.plsp)
		lws_spawn_piped_destroy(lsp->info.plsp);

	/* then do the parent callback informing it's destroyed */

	if (cb)
		cb(opaque, &res, &si, n);

	return 1; /* was reaped */
}

/*
 * We send the child a SIGTERM, that's all.
 *
 * The process should terminate, closing the stdwsi.  The stdwsi pipes on
 * our side should indicate they need handling and CLOSE.  When the last
 * one CLOSEs, the lws_spawn_stdwsi_closed() api should do the reap.
 */

int
lws_spawn_piped_kill_child_process(struct lws_spawn_piped *lsp)
{
	int status, n;

	if (lsp->child_pid <= 0)
		return 1;

	lsp->ungraceful = 1; /* don't wait for flushing, just kill it */

	if (lsp->reaped)
		/*
		 * He went and was collected already: his pid, and the id of
		 * his process group, may be somebody else's by now
		 */
		return 1;

	/* kill the process group */
	n = kill(-lsp->child_pid, SIGTERM);
	lwsl_debug("%s: SIGTERM child PID %d says %d (errno %d)\n", __func__,
		   lsp->child_pid, n, errno);
	if (n < 0) {
		/*
		 * hum seen errno=3 when process is listed in ps,
		 * it seems we don't always retain process grouping
		 *
		 * Direct these fallback attempt to the exact child
		 */
		n = kill(lsp->child_pid, SIGTERM);
		if (n < 0) {
			n = kill(lsp->child_pid, SIGPIPE);
			if (n < 0) {
				n = kill(lsp->child_pid, SIGKILL);
				if (n < 0)
					lwsl_info("%s: SIGKILL PID %d "
						 "failed errno %d "
						 "(maybe zombie)\n", __func__,
						 lsp->child_pid, errno);
			}
		}
	}

	/* He could be unkillable because he's a zombie */

	n = 1;
	while (n > 0) {
		n = waitpid(-lsp->child_pid, &status, WNOHANG);
		if (n <= 0 && !lsp->reaped)
			n = waitpid(lsp->child_pid, &status, WNOHANG);
		if (n > 0)
			lwsl_debug("%s: reaped PID %d\n", __func__, n);
		if (n == lsp->child_pid)
			lws_spawn_note_reaped(lsp, &status);
	}

	return 0;
}

#if defined(__linux__)
/*
 * The cgroup lws_spawn_prepare_self_cgroup() made the parent of the ones
 * children get, "/system.slice/sai-builder.service" say, or empty if it
 * wasn't called or couldn't: the process itself has moved down into a leaf
 * of it, so this isn't what /proc/self/cgroup says any more.  One per
 * process, as the process's place in the cgroup tree is.
 */
static char lws_spawn_cgroup_parent[256];
#endif

int
lws_spawn_get_self_cgroup(char *cgroup, size_t max)
{
#if defined(__linux__)
	int fd = open("/proc/self/cgroup", O_RDONLY);
	char *p, s[256], *end = &s[sizeof(s) - 1];
	ssize_t r;
	size_t ur;

	if (fd < 0) {
		lwsl_err("%s: unable to open /proc/self/cgroup\n", __func__);
		return 1;
	}

	r = read(fd, s, sizeof(s) - 2);
	close(fd);
	if (r < 0) {
		lwsl_err("%s: unable to read from /proc/self/cgroup\n", __func__);

		return 1;
	}
	ur = (size_t)r;

	s[ur] = '\0'; 
	p = (char *)strchr(s, ':');

	if (!p) {
		lwsl_err("%s: unable to find first :  '%s'\n", __func__, s);
		return 1;
	}

	p = (char *)strchr(p + 1, ':');
	if (!p || lws_ptr_diff_size_t(end, p) < 3) {
		lwsl_err("%s: unable to find second :  '%s'\n", __func__, s);

		return 1;
	}
	p++;

	/* name starts from p to NUL */

	ur = strlen(p);

	if (p[ur - 1] == '\n')
		p[--ur] = '\0';

	if (ur > max - 1) {
		lwsl_err("%s: cgroup name too large :  '%s'\n", __func__, s);

		return 1;
	}

	memcpy(cgroup, p, ur + 1u);

	return 0;
#else
	return 1;
#endif
}

/*
 * Deals with spawning a subprocess and executing it securely with stdin/out/err
 * diverted into pipes
 */

struct lws_spawn_piped *
lws_spawn_piped(const struct lws_spawn_piped_info *i)
{
	const struct lws_protocols *pcol = NULL;
	struct lws_context *context = i->vh->context;
	struct lws_context_per_thread *pt = &context->pt[(int)i->tsi];
	struct lws_spawn_piped *lsp;
#if defined(__linux__)
	int do_cgroup = 0;
#endif
	const char *wd;
	int n, m;

	if (i->protocol_name)
		pcol = lws_vhost_name_to_protocol(i->vh, i->protocol_name);

	if (!pcol && i->ops)
		/*
		 * Spawns that bring their own role ops (eg, CGI) service
		 * POLLIN themselves and never dispatch through
		 * wsi->a.protocol->callback, so any protocol will do for
		 * those, as long as it is one of their own vhost's.  The
		 * vhost's first protocol is told of the pipes' poll changes
		 * and their end, and like any protocol callback it may look
		 * up its per-vhost data by the wsi's protocol.
		 */
		pcol = i->vh->protocols;

	if (!pcol) {
		/*
		 * The first vhost is the internal system vhost, whose [0]
		 * protocol is async-dns; a callback that ignores
		 * LWS_CALLBACK_RAW_RX_FILE.  Binding it silently means the
		 * first thing the child writes to stdout or stderr leaves
		 * the pipe permanently POLLIN, spinning the event loop at
		 * 100% CPU forever.
		 */
		lwsl_err("%s: no usable protocol for stdio pipes (%s)\n", __func__,
			 i->protocol_name ? i->protocol_name : "none given");

		return NULL;
	}

	lsp = lws_zalloc(sizeof(*lsp), __func__);
	if (!lsp)
		return NULL;

	/* wholesale take a copy of info */
	lsp->info = *i;
	lsp->reap_retry_budget = 20;

#if defined(__linux__)
	lsp->cgroup_path[0] = '\0';
#endif

	if (i->p_cgroup_ret)
		*i->p_cgroup_ret = 1; /* Default to cgroup failed */

	/*
	 * Prepare the stdin / out / err pipes
	 */

	for (n = 0; n < 3; n++) {
		lsp->pipe_fds[n][0] = -1;
		lsp->pipe_fds[n][1] = -1;
	}

	/* create pipes for [stdin|stdout] and [stderr] */

	if (i->pty_mode) {
		int master = posix_openpt(O_RDWR | O_NOCTTY);
		if (master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0) {
			char *slavename = ptsname(master);
			if (slavename) {
				int slave = open(slavename, O_RDWR | O_NOCTTY);
					if (slave >= 0) {
						struct termios t;

						if (!tcgetattr(slave, &t)) {
							if (i->disable_ctrlc) {
								t.c_lflag &= ~(tcflag_t)(ISIG | ECHO | ICANON);
							} else {
								t.c_lflag |= ISIG | ECHO | ICANON;
								t.c_cc[VINTR] = 3; /* ^C */
							}
							tcsetattr(slave, TCSANOW, &t);
						}

						/* map stdin, stdout, stderr to the PTY slave */
						lsp->pipe_fds[LWS_STDIN][0] = slave;   /* child reads from slave */
						lsp->pipe_fds[LWS_STDIN][1] = master;  /* parent rw to master */
						lsp->pipe_fds[LWS_STDOUT][0] = -1;     /* fused with stdin */
						lsp->pipe_fds[LWS_STDOUT][1] = slave;  /* child writes to slave */
						lsp->pipe_fds[LWS_STDERR][0] = -1;     /* no separate reader for stderr */
						lsp->pipe_fds[LWS_STDERR][1] = slave;  /* child writes to slave */
					}
			}
		}
		if (lsp->pipe_fds[LWS_STDIN][0] == -1) {
			lwsl_err("%s: posix_openpt failed\n", __func__);
			goto bail1;
		}
	}

	for (n = 0; n < 3; n++) {
		if (!i->pty_mode) {
#if defined(LWS_HAVE_PIPE2)
			if (pipe2(lsp->pipe_fds[n], O_CLOEXEC) == -1)
				goto bail1;

			continue;
#else
			if (pipe(lsp->pipe_fds[n]) == -1)
				goto bail1;
#endif
		}

		/*
		 * Every fd we hold here is CLOEXEC, both ends: a spawn issued
		 * concurrently on another pt must not inherit them, or its
		 * child keeps our stdout / stderr wr side open and we never see
		 * EOF on them.  The child clears it for its own 0, 1 and 2
		 * after the dup2()s below.
		 */

		if (lsp->pipe_fds[n][0] >= 0 &&
		    lws_plat_apply_FD_CLOEXEC(lsp->pipe_fds[n][0]))
			lwsl_info("%s: FD_CLOEXEC didn't stick\n", __func__);

		if (lsp->pipe_fds[n][1] >= 0 &&
		    lws_plat_apply_FD_CLOEXEC(lsp->pipe_fds[n][1]))
			lwsl_info("%s: FD_CLOEXEC didn't stick\n", __func__);
	}

	/*
	 * At this point, we have 6 pipe fds open on lws side and no wsis
	 * bound to them
	 */

	/*
	 * Each pipe end we keep is a wsi with a place in the pt's fds table.
	 * Make sure they all fit before making any of them, rather than
	 * finding out one insert at a time part of the way through.
	 */

	for (n = 0, m = 0; n < 3; n++)
		if (lsp->pipe_fds[n][n == 0] != -1)
			m++;

	if ((unsigned int)pt->fds_count + (unsigned int)m >
					context->fd_limit_per_thread) {
		lwsl_err("%s: no room in fds table for %d stdio pipes\n",
			 __func__, m);
		goto bail1;
	}

	/* create wsis for each stdin/out/err fd */

	for (n = 0; n < 3; n++) {
		if (lsp->pipe_fds[n][n == 0] == -1)
			continue;

		lsp->stdwsi[n] = lws_create_stdwsi(i->vh->context, i->tsi,
					  i->ops ? i->ops : &role_ops_raw_file);
		if (!lsp->stdwsi[n]) {
			lwsl_err("%s: unable to create lsp stdwsi\n", __func__);
			goto bail2;
		}

                __lws_lc_tag(i->vh->context, &i->vh->context->lcg[LWSLCG_WSI],
                	     &lsp->stdwsi[n]->lc, "nspawn-stdwsi-%d", n);

		lsp->stdwsi[n]->io->lsp_channel = (uint8_t)n;
		lws_vhost_bind_wsi(i->vh, lsp->stdwsi[n]);
		lsp->stdwsi[n]->a.protocol = pcol;
		lsp->stdwsi[n]->a.opaque_user_data = i->opaque;

		lwsl_debug("%s: lsp stdwsi %p: pipe idx %d -> fd %d / %d\n", __func__,
			   lsp->stdwsi[n], n, lsp->pipe_fds[n][n == 0],
			   lsp->pipe_fds[n][n != 0]);

		/* read side is 0, stdin we want the write side, others read */

		lsp->stdwsi[n]->io->desc.sockfd = lsp->pipe_fds[n][n == 0];
		if (fcntl(lsp->pipe_fds[n][n == 0], F_SETFL, O_NONBLOCK) < 0) {
			lwsl_err("%s: setting NONBLOCK failed\n", __func__);
			goto bail2;
		}

		/*
		 * We have bound 3 x pipe fds to wsis, wr side of stdin and rd
		 * side of stdout / stderr... those are marked CLOEXEC so they
		 * won't go through the fork
		 *
		 * rd side of stdin and wr side of stdout / stderr are open but
		 * not bound to anything on lws side.
		 */
	}

	/*
	 * Stitch the wsi fd into the poll wait
	 */

	lws_pt_lock(pt, __func__);

	for (n = 0; n < 3; n++) {
		if (!lsp->stdwsi[n])
			continue;

		if (context->event_loop_ops->sock_accept)
			if (context->event_loop_ops->sock_accept(lsp->stdwsi[n]))
				goto bail3_unlock;

		if (__insert_wsi_socket_into_fds(context, lsp->stdwsi[n]))
			goto bail3_unlock;

		lws_dll2_remove(&lsp->stdwsi[n]->pre_natal);
	}

	if (lsp->stdwsi[LWS_STDIN]) {
		if (i->pty_mode) {
			if (lws_change_pollfd(lsp->stdwsi[LWS_STDIN], 0, LWS_POLLIN | LWS_POLLOUT))
				goto bail3_unlock;
		} else {
			if (lws_change_pollfd(lsp->stdwsi[LWS_STDIN], LWS_POLLIN, LWS_POLLOUT))
				goto bail3_unlock;
		}
	}
	if (lsp->stdwsi[LWS_STDOUT] && lws_change_pollfd(lsp->stdwsi[LWS_STDOUT], LWS_POLLOUT, LWS_POLLIN))
		goto bail3_unlock;
	if (lsp->stdwsi[LWS_STDERR] && lws_change_pollfd(lsp->stdwsi[LWS_STDERR], LWS_POLLOUT, LWS_POLLIN))
		goto bail3_unlock;

	lws_pt_unlock(pt);

	lwsl_info("%s: fds in %d, out %d, err %d\n", __func__,
		   lsp->stdwsi[LWS_STDIN] ? lsp->stdwsi[LWS_STDIN]->io->desc.sockfd : -1,
		   lsp->stdwsi[LWS_STDOUT] ? lsp->stdwsi[LWS_STDOUT]->io->desc.sockfd : -1,
		   lsp->stdwsi[LWS_STDERR] ? lsp->stdwsi[LWS_STDERR]->io->desc.sockfd : -1);
 
#if defined(__linux__)
	if (i->cgroup_name_suffix && i->cgroup_name_suffix[0]) {
		char self_cg[256];
		int domain = 1;

		/*
		 * Under a parent lws_spawn_prepare_self_cgroup() set up, the
		 * child's cgroup is a domain cgroup of its own, with the
		 * controllers the parent has: its memory is what the kernel
		 * charges it, and cgroup.procs lists what's in it.  Without
		 * one, it's made under our own cgroup, which has us in it, so
		 * it can only be threaded: cpu is still counted there, but
		 * memory isn't, and the sampler has to walk the process tree.
		 */
		if (lws_spawn_cgroup_parent[0])
			lws_strncpy(self_cg, lws_spawn_cgroup_parent, sizeof(self_cg));
		else {
			domain = 0;
			if (lws_spawn_get_self_cgroup(self_cg, sizeof(self_cg) - 1)) {
				lwsl_err("%s: failed to get self cgroup\n", __func__);
				self_cg[0] = '\0';
			}
		}

		if (self_cg[0]) {
			lws_snprintf(lsp->cgroup_path, sizeof(lsp->cgroup_path),
			     "/sys/fs/cgroup%s/%s", self_cg, i->cgroup_name_suffix);

			n = mkdir(lsp->cgroup_path, 0755);
			if (n && errno == EEXIST) {
				int tries = 20;

				/*
				 * Left from before, by an earlier child that
				 * left something running in it: that goes,
				 * and after a moment for it to leave, so does
				 * the dir, so this child gets a clean one
				 * whose cpu and memory are its own
				 */
				lwsl_notice("%s: cgroup %s left from before, "
					    "clearing it\n", __func__,
					    lsp->cgroup_path);

				/*
				 * An orphan still holding this path would
				 * take the dir, and what this child puts in
				 * it, for his own leftovers once collected:
				 * the dir is this child's now.  One that was
				 * only the dir has nothing left to do.
				 */
				lws_start_foreach_dll_safe(struct lws_dll2 *,
						d, d1, pt->spawn_orphans.head) {
					lws_spawn_orphan_t *o = lws_container_of(
						d, lws_spawn_orphan_t, list);

					if (strcmp(o->cgroup_path,
						   lsp->cgroup_path))
						continue;
					if (o->pid > 0) {
						o->cgroup_path[0] = '\0';
						continue;
					}
					lws_dll2_remove(&o->list);
					lws_free(o);
				} lws_end_foreach_dll_safe(d, d1);

				lws_spawn_cgroup_kill(lsp->cgroup_path);
				while (rmdir(lsp->cgroup_path) &&
				       errno == EBUSY && tries--)
					usleep(2000);
				n = mkdir(lsp->cgroup_path, 0755);
			}
			if (n) {
				lwsl_warn("%s: failed to generate cgroup dir %s: errno %d\n",
						__func__, lsp->cgroup_path, errno);
				lsp->cgroup_path[0] = '\0';
			} else {
				char pth[300];
				int cfd;

				if (!domain) {
					lws_snprintf(pth, sizeof(pth), "%s/cgroup.type", lsp->cgroup_path);
					cfd = lws_open(pth, LWS_O_WRONLY);
					if (cfd >= 0) {
						if (write(cfd, "threaded", 8) != 8)
							lwsl_warn("%s: failed to write threaded\n", __func__);

						close(cfd);
					}
				}

				lwsl_info("%s: created %s cgroup %s\n", __func__,
					  domain ? "domain" : "threaded", lsp->cgroup_path);
				lws_snprintf(pth, sizeof(pth), "%s/pids.max", lsp->cgroup_path);
				cfd = lws_open(pth, LWS_O_WRONLY);
				if (cfd >= 0) {
					if (write(cfd, "max", 3) != 3)
						lwsl_warn("%s: failed to write max\n", __func__);

					close(cfd);
				}

				do_cgroup = 1;
			}
		}
	}

	if (i->p_cgroup_ret)
		/* Report cgroup success to caller */
		*i->p_cgroup_ret = !do_cgroup;

#endif

	/* we are ready with the redirection pipes... do the (v)fork */
#if defined(__sun) || !defined(LWS_HAVE_VFORK) || !defined(LWS_HAVE_EXECVPE) || defined(__clang_analyzer__)
	lsp->child_pid = fork();
#else
	lsp->child_pid = vfork();
#endif
	if (lsp->child_pid < 0) {
		lwsl_err("%s: fork failed, errno %d", __func__, errno);
		goto bail3;
	}

#if defined(__linux__)
	if (!lsp->child_pid)
		prctl(PR_SET_PDEATHSIG, SIGTERM);
#endif

	if (!lsp->child_pid && lsp->info.disable_ctrlc)
		/*
		 * Stops non-daemonized main processess getting SIGINT from TTY.
		 *
		 * Only the child may do this... if the parent did it too, it
		 * would move the whole server into a new process group, so the
		 * kill(-pid) / waitpid(-pid) in
		 * lws_spawn_piped_kill_child_process() would no longer refer to
		 * the group of children spawned without disable_ctrlc.
		 */
#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
		setpgid(0, 0);
#else
		setpgrp();
#endif

	if (lsp->child_pid) {

		/*
		 * We are the parent process.  Only now there is a child can
		 * the stdwsi become children of the opt_parent wsi: the
		 * unwinding below frees them directly, and so must never find
		 * them on its list of children, where its close would walk
		 * over them after they were freed.
		 */

		if (i->opt_parent) {
			lws_pt_lock(pt, __func__);
			for (n = 0; n < 3; n++) {
				if (!lsp->stdwsi[n])
					continue;
				lsp->stdwsi[n]->parent = i->opt_parent;
				lws_dll2_add_head(&lsp->stdwsi[n]->sibling_list,
					&i->opt_parent->child_list_owner);
			}
			lws_pt_unlock(pt);
		}

		/*
		 * We can close our copy of the "other" side of the pipe fds,
		 * ie, rd for stdin and wr for stdout / stderr.
		 */
		for (n = 0; n < 3; n++) {
			/* these guys didn't have any wsi footprint */
			if (lsp->pipe_fds[n][n != 0] >= 0) {
				close(lsp->pipe_fds[n][n != 0]);
				/* if fused, prevent double close */
				if (i->pty_mode && n == LWS_STDIN) {
					lsp->pipe_fds[LWS_STDOUT][1] = -1;
					lsp->pipe_fds[LWS_STDERR][1] = -1;
				}
			}
		}

		lsp->pipes_alive = i->pty_mode ? 1 : 3;
		lsp->created = lws_now_usecs();

		lwsl_info("%s: lsp %p spawned PID %d\n", __func__, lsp,
			  lsp->child_pid);

		/*
		 * If he wants to know what it used, keep track of the memory
		 * of its whole process tree while it runs.  The first look is
		 * soon, so even a short-lived child is seen at least once.
		 */
		if (i->res)
			lws_sul_schedule(context, i->tsi, &lsp->sul_mem,
					 lws_spawn_tree_sample_cb,
					 LWS_SPAWN_TREE_SAMPLE_US / 4);

		if (i->timeout_us)
			lws_sul_schedule(context, i->tsi, &lsp->sul, lws_spawn_timeout,
					 i->timeout_us);

		if (i->owner)
			lws_dll2_add_head(&lsp->dll, i->owner);

		if (i->timeout_us)
			lws_sul_schedule(context, i->tsi, &lsp->sul,
					 lws_spawn_timeout, i->timeout_us);

               if (i->plsp)
                       *i->plsp = lsp;

		return lsp;
	}

	/*
	 * We are the forked process, redirect and kill inherited things.
	 *
	 * Because of vfork(), we cannot do anything that changes pages in
	 * the parent environment.  Stuff that changes kernel state for the
	 * process is OK.  Stuff that happens after the execvpe() is OK.
	 *
	 * That means: no logging (the log emit path reaches user callbacks and
	 * lws context state), no exit() (it runs atexit handlers and flushes
	 * the parent's stdio), and never any of the bailN: labels below, which
	 * are the parent's unwind and would free the parent's heap objects from
	 * here.  We can only leave via exec, or _exit() with a code that says
	 * what went wrong:
	 *
	 *   1: exec failed		121: could not join cgroup
	 *   2: chroot failed		122: could not open cgroup.procs
	 *   3: dup2 of a stdio fd failed
	 */

#if defined(__linux__)
	if (lsp->cgroup_path[0]) {
		char path[300], pid_str[20];
		int fd, len;

		/*
		 * We are the new child process. We must move ourselves into
		 * the cgroup created for us by the parent.
		 */
		lws_snprintf(path, sizeof(path) - 1, "%s/cgroup.procs", lsp->cgroup_path);
		fd = open(path, O_WRONLY);
		if (fd >= 0) {
			len = lws_snprintf(pid_str, sizeof(pid_str) - 1, "%d", (int)getpid());
			if (write(fd, pid_str, (size_t)len) != (ssize_t)len) {
				/*
				 * using lwsl_err here is unsafe in vfork()
				 * child, just exit with a special code
				 */
				_exit(121);
			}
			close(fd);
		} else
			_exit(122);
	}
#endif

	if (i->chroot_path && chroot(i->chroot_path))
		_exit(2);

	/* nothing we can safely say about a failure from in here */
	n = chdir("/");

	/* cwd: somewhere we can at least read things and enter it */

	wd = i->wd;
	if (!wd)
		wd = "/tmp";
	/* ditto... the child just keeps the cwd it has */
	n = chdir(wd);
	(void)n;

	/*
	 * Bind the child's stdin / out / err to its side of our pipes
	 */

	{
		int cfd[3];

		for (m = 0; m < 3; m++)
			cfd[m] = lsp->pipe_fds[m][m != 0];

		for (m = 0; m < 3; m++) {
			if (cfd[m] < 0)
				continue;
			if (dup2(cfd[m], m) < 0)
				_exit(3);

			/*
			 * dup2() clears FD_CLOEXEC on the new fd... except
			 * when oldfd == newfd, where it does nothing at all.
			 * Clear it ourselves for that case, or we would exec
			 * with no stdin / stdout / stderr.
			 */
			if (cfd[m] == m)
				(void)fcntl(m, F_SETFD, 0);
		}

		for (m = 0; m < 3; m++) {
			if (cfd[m] >= 0 && cfd[m] != 0 && cfd[m] != 1 && cfd[m] != 2) {
				close(cfd[m]);
				if (i->pty_mode && m == LWS_STDIN) {
					cfd[LWS_STDOUT] = -1; /* Prevent double close */
					cfd[LWS_STDERR] = -1; /* Prevent double close */
				}
			}
		}

		if (i->pty_mode) {
			setsid();
#if !defined(__sun) && !defined(__HAIKU__) && !defined(__CYGWIN__)
			ioctl(0, TIOCSCTTY, 0);
			{
				pid_t pgrp = getpgrp();
				if (pgrp >= 0)
					tcsetpgrp(0, pgrp);
			}
#endif
		}
	}



#if defined(__sun) || !defined(LWS_HAVE_VFORK) || !defined(LWS_HAVE_EXECVPE)
#if defined(__linux__) || defined(__APPLE__) || defined(__sun)
	m = 0;
	while (i->env_array && i->env_array[m]){
		const char *p = strchr(i->env_array[m], '=');
		int naml = lws_ptr_diff(p, i->env_array[m]);
		char enam[32];

		if (p) {
			lws_strnncpy(enam, i->env_array[m], naml, sizeof(enam));
			setenv(enam, p + 1, 1);
		}
		m++;
	}
#endif
	execvp(i->exec_array[0], (char * const *)&i->exec_array[0]);
#else
	execvpe(i->exec_array[0], (char * const *)&i->exec_array[0],
		(char **)&i->env_array[0]);
#endif

	/* exec failed... we may not log from here, see the note above */

	_exit(1);

bail3_unlock:
	lws_pt_unlock(pt);
bail3:
	/* __remove_wsi_socket_from_fds() mutates pt->fds under the pt lock */

	lws_pt_lock(pt, __func__);
	while (--n >= 0)
		if (lsp->stdwsi[n])
			__remove_wsi_socket_from_fds(lsp->stdwsi[n]);
	lws_pt_unlock(pt);

bail2:
	/*
	 * __lws_free_wsi() unbinds the vhost, under the context lock, and
	 * resets the wsi, which changes the pt's sul lists, under the pt
	 * lock: context lock, then pt lock, as close does.  The
	 * stdwsi are nobody's children yet, that waits for the fork to have
	 * worked, so nothing else can be holding on to them.
	 */

	lws_context_lock(context, __func__);
	lws_pt_lock(pt, __func__);
	for (n = 0; n < 3; n++)
		if (lsp->stdwsi[n])
			__lws_free_wsi(lsp->stdwsi[n]);
	lws_pt_unlock(pt);
	lws_context_unlock(context);

bail1:
	if (i->pty_mode) {
		/*
		 * In pty mode, the stdout and stderr wr sides are aliases of
		 * the single pty slave fd that is also stdin's rd side... only
		 * close it once (the parent and child paths after the fork
		 * take the same care)
		 */
		lsp->pipe_fds[LWS_STDOUT][1] = -1;
		lsp->pipe_fds[LWS_STDERR][1] = -1;
	}

	for (n = 0; n < 3; n++) {
		if (lsp->pipe_fds[n][0] >= 0)
			close(lsp->pipe_fds[n][0]);
		if (lsp->pipe_fds[n][1] >= 0)
			close(lsp->pipe_fds[n][1]);
		lsp->pipe_fds[n][0] = lsp->pipe_fds[n][1] = -1;
	}

	lws_free(lsp);

	lwsl_err("%s: failed\n", __func__);

	return NULL;
}

void
lws_spawn_closedown_stdwsis(struct lws_spawn_piped *lsp)
{
	int n;

	for (n = 0; n < 3; n++)
		if (lsp->stdwsi[n])
			lws_wsi_close(lsp->stdwsi[n], LWS_TO_KILL_ASYNC);
}

int
lws_spawn_stdwsi_closed(struct lws_spawn_piped *lsp, struct lws *wsi)
{
	int n;

	/*
	 * This is part of the normal cleanup path, check if the lsp has already
	 * been destroyed by a timeout or other error path. If the stdwsi that
	 * is closing has already been nulled out, we have already been through
	 * destroy.  A handler that finds its lsp through info.plsp gets NULL
	 * once lws_spawn_piped_destroy() has cleared it: same thing.
	 */
	if (!lsp)
		return 0;

	for (n = 0; n < 3; n++)
		if (lsp->stdwsi[n] == wsi)
			goto found;

	/* Not found, so must have been destroyed already */
	// lwsl_warn("%s: ----------------- didn't find stdwsi on lsp\n", __func__);

	return 0;

found:
 
	assert(lsp);
	lsp->pipes_alive--;
	lwsl_debug("%s: pipes alive %d\n", __func__, lsp->pipes_alive);

	for (n = 0; n < 3; n++)
		if (lsp->stdwsi[n] == wsi)
			lsp->stdwsi[n] = NULL;

	/* his stdin alone may never close by itself, see above */
	if (!lsp->pipes_alive || lws_spawn_only_stdin_open(lsp))
		lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
				 &lsp->sul_reap, lws_spawn_sul_reap, 1);

	return !lsp->pipes_alive;
}

int
lws_spawn_get_stdwsi_open_count(struct lws_spawn_piped *lsp)
{
	return lsp->pipes_alive;
}

int
lws_spawn_get_stdfd(struct lws *wsi)
{
	return wsi->io->lsp_channel;
}

#if defined(__linux__)

/* give the user who will make the children's cgroups the files they need */

static void
lws_spawn_cgroup_chown(const char *path, uid_t uid, gid_t gid)
{
	if (uid == (uid_t)-1 && gid == (gid_t)-1)
		return;

	if (chown(path, uid, gid) < 0)
		lwsl_warn("%s: failed to chown %s: %s\n", __func__, path,
			  strerror(errno));
}

/*
 * Enable, for the parent's children, each of the controllers we want that
 * the parent has.  One at a time: a write naming one it doesn't have, io
 * commonly, fails as a whole and enables nothing.
 */

static void
lws_spawn_cgroup_enable(const char *parent)
{
	static const char * const want[] = { "cpu", "memory", "pids", "io" };
	char path[300], have[256], ctl[16];
	size_t n;
	int fd;
	ssize_t r;

	lws_snprintf(path, sizeof(path), "%s/cgroup.controllers", parent);
	fd = lws_open(path, LWS_O_RDONLY);
	if (fd < 0)
		return;
	r = read(fd, have, sizeof(have) - 1);
	close(fd);
	if (r <= 0)
		return;
	have[r] = '\0';

	lws_snprintf(path, sizeof(path), "%s/cgroup.subtree_control", parent);
	fd = lws_open(path, LWS_O_WRONLY);
	if (fd < 0) {
		lwsl_notice("%s: cannot open %s: %s\n", __func__, path,
			    strerror(errno));
		return;
	}

	for (n = 0; n < LWS_ARRAY_SIZE(want); n++) {
		size_t wl = strlen(want[n]);
		const char *p = have;
		int len;

		/* a whole word in the list: "cpuset" isn't "cpu" */
		while ((p = strstr(p, want[n])) &&
		       ((p != have && p[-1] != ' ') ||
			(p[wl] && p[wl] != ' ' && p[wl] != '\n')))
			p += wl;
		if (!p)
			continue;

		len = lws_snprintf(ctl, sizeof(ctl), "+%s", want[n]);
		if (write(fd, ctl, (size_t)len) != (ssize_t)len)
			lwsl_warn("%s: enabling %s in %s: %s\n", __func__,
				  want[n], parent, strerror(errno));
	}

	close(fd);
}
#endif

int
lws_spawn_prepare_self_cgroup(const char *user, const char *group)
{
#if defined(__linux__)
	uid_t uid = (uid_t)-1;
	gid_t gid = (gid_t)-1;
	char path[300], self_cgroup[256], parent[280], pid_str[20];
	int fd, len;

	if (lws_spawn_get_self_cgroup(self_cgroup, sizeof(self_cgroup) - 1)) {
		lwsl_err("%s: unable to get self cgroup\n", __func__);

		return 1;
	}

	lws_snprintf(parent, sizeof(parent), "/sys/fs/cgroup%s", self_cgroup);

	/*
	 * Our cgroup has us in it, and a cgroup with processes of its own
	 * can't give its children domain controllers like memory, nor let a
	 * domain child have processes: the children would have to be
	 * threaded, which only share out cpu.  So we move ourselves down into
	 * a leaf of our cgroup, leaving it with no processes of its own, and
	 * then it can hand what it has to the children made beside the leaf.
	 *
	 * It's 0755 like the children's cgroups and those systemd makes: a
	 * cgroup dir holds no secrets, others can only read its stats, and
	 * writing its control files is governed by their own modes.
	 */

	lws_snprintf(path, sizeof(path), "%s/lws", parent);
	if (mkdir(path, 0755) && errno != EEXIST) { // NOSONAR
		/*
		 * No cgroup to move into, eg, the cgroup fs is read-only to
		 * us: we stay where we are, and children get threaded cgroups
		 * under us, if they can be made at all, measured by walking
		 * the process tree
		 */
		lwsl_warn("%s: unable to mkdir %s: %s\n", __func__, path,
			  strerror(errno));
		fd = -1;
	} else {
		lws_snprintf(path, sizeof(path), "%s/lws/cgroup.procs", parent);
		fd = lws_open(path, LWS_O_WRONLY);
		if (fd < 0)
			lwsl_warn("%s: cannot open %s: %s\n", __func__, path,
				  strerror(errno));
	}

	if (fd >= 0) {
		len = lws_snprintf(pid_str, sizeof(pid_str), "%d", (int)getpid());
		if (write(fd, pid_str, (size_t)len) != (ssize_t)len)
			lwsl_warn("%s: unable to move into %s: %s\n", __func__,
				  path, strerror(errno));
		else {
			lws_spawn_cgroup_enable(parent);
			lws_strncpy(lws_spawn_cgroup_parent, self_cgroup,
				    sizeof(lws_spawn_cgroup_parent));
		}
		close(fd);
	}

	if (user) {
#if defined(LWS_HAVE_GETPWNAM_R)
		struct passwd pwd, *result = NULL;
		char buf[1024];

		getpwnam_r(user, &pwd, buf, sizeof(buf), &result);
		if (result)
			uid = result->pw_uid;
#else
		struct passwd *pwd;

		pwd = getpwnam(user);
		if (pwd)
			uid = pwd->pw_uid;
#endif
		else
			lwsl_warn("%s: user '%s' not found\n", __func__, user);
	}
	if (group) {
#if defined(LWS_HAVE_GETGRNAM_R)
		struct group grp, *result = NULL;
		char buf[1024];

		if (!getgrnam_r(group, &grp, buf, sizeof(buf), &result) && result)
			gid = result->gr_gid;
#else
		struct group *grp;

		grp = getgrnam(group);
		if (grp)
			gid = grp->gr_gid;
#endif
		else
			lwsl_warn("%s: group '%s' not found\n", __func__, group);
	}

	/*
	 * After we drop privileges, each child's cgroup is made in the parent
	 * and the child moves itself from our leaf into it: that takes write
	 * on the parent's cgroup.procs, the common ancestor of the move, and
	 * on the parent dir to make the child's
	 */

	if (uid != (uid_t)-1 || gid != (gid_t)-1)
		lwsl_notice("%s: switching %s to %d:%d\n", __func__, parent,
			    (int)uid, (int)gid);

	lws_spawn_cgroup_chown(parent, uid, gid);
	lws_snprintf(path, sizeof(path), "%s/cgroup.procs", parent);
	lws_spawn_cgroup_chown(path, uid, gid);
	lws_snprintf(path, sizeof(path), "%s/cgroup.subtree_control", parent);
	lws_spawn_cgroup_chown(path, uid, gid);
	lws_snprintf(path, sizeof(path), "%s/lws", parent);
	lws_spawn_cgroup_chown(path, uid, gid);
	lws_snprintf(path, sizeof(path), "%s/lws/cgroup.procs", parent);
	lws_spawn_cgroup_chown(path, uid, gid);

	lwsl_notice("%s: lws cgroup parent configured: %s, children get %s "
		    "cgroups\n", __func__, parent,
		    lws_spawn_cgroup_parent[0] ? "domain" : "threaded");

	return 0;
#else
	return 1; /* Not supported on this platform */
#endif
}

lws_filefd_type
lws_spawn_get_fd_stdxxx(struct lws_spawn_piped *lsp, int std_idx)
{
	assert(std_idx >= 0 && std_idx < 3);

	return lsp->pipe_fds[std_idx][!!(std_idx == 0)];
}

const char *
lws_spawn_get_cgroup_path(struct lws_spawn_piped *lsp)
{
#if defined(__linux__)
	if (lsp && lsp->cgroup_path[0])
		return lsp->cgroup_path;
#endif

	return NULL;
}
