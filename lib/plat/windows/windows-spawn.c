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

#include "private-lib-core.h"

#include <tchar.h>
#include <stdio.h>
#include <strsafe.h>
#include <psapi.h>

#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

#ifndef PROC_THREAD_ATTRIBUTE_HANDLE_LIST
#define PROC_THREAD_ATTRIBUTE_HANDLE_LIST 0x00020002
#endif

typedef VOID* HPCON;
typedef HRESULT (WINAPI *PFN_CREATE_PSEUDO_CONSOLE)(COORD, HANDLE, HANDLE, DWORD, HPCON*);
typedef VOID (WINAPI *PFN_CLOSE_PSEUDO_CONSOLE)(HPCON);
typedef BOOL (WINAPI *PFN_INITIALIZE_PROC_THREAD_ATTRIBUTE_LIST)(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD, PSIZE_T);
typedef BOOL (WINAPI *PFN_UPDATE_PROC_THREAD_ATTRIBUTE)(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD_PTR, PVOID, SIZE_T, PVOID, PSIZE_T);
typedef VOID (WINAPI *PFN_DELETE_PROC_THREAD_ATTRIBUTE_LIST)(LPPROC_THREAD_ATTRIBUTE_LIST);

void
lws_spawn_timeout(struct lws_sorted_usec_list *sul)
{
	struct lws_spawn_piped *lsp = lws_container_of(sul,
					struct lws_spawn_piped, sul);

	lwsl_warn("%s: spawn exceeded timeout, killing\n", __func__);

	lws_spawn_piped_kill_child_process(lsp);
}

void
lws_spawn_sul_reap(struct lws_sorted_usec_list *sul)
{
	struct lws_spawn_piped *lsp = lws_container_of(sul,
					struct lws_spawn_piped, sul_reap);

       lwsl_info("%s: reaping spawn after last stdpipe, tries left %d\n",
		    __func__, lsp->reap_retry_budget);
	if (!lws_spawn_reap(lsp) && !lsp->pipes_alive) {
		if (--lsp->reap_retry_budget) {
			lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
					 &lsp->sul_reap, lws_spawn_sul_reap,
					 250 * LWS_US_PER_MS);
		} else {
			lwsl_err("%s: Unable to reap lsp %p, killing\n",
				 __func__, lsp);
			lsp->reap_retry_budget = 20;
			lws_spawn_piped_kill_child_process(lsp);
		}
	}
}

static struct lws *
lws_create_basic_wsi(struct lws_context *context, int tsi,
		     const struct lws_role_ops *ops)
{
	struct lws_context_per_thread *pt = &context->pt[tsi];
	struct lws *new_wsi;

	if(lws_dll2_is_empty(&context->vhost_list_owner))
		return NULL;

	if ((unsigned int)pt->fds_count ==
	    context->fd_limit_per_thread - 1) {
		lwsl_err("no space for new conn\n");
		return NULL;
	}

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

	new_wsi->io->position_in_fds_table = LWS_NO_FDS_POS;

	/*
	 * these can only be set once the protocol is known
	 * we set an unestablished connection's protocol pointer
	 * to the start of the defauly vhost supported list, so it can look
	 * for matching ones during the handshake
	 */

	new_wsi->user_space = NULL;
	new_wsi->io->desc.sockfd = LWS_SOCK_INVALID;

	return new_wsi;
}

void
lws_spawn_piped_destroy(struct lws_spawn_piped **_lsp)
{
	struct lws_spawn_piped *lsp = *_lsp;
	struct lws *wsi;
	int n;

	if (!lsp)
		return;

	/*
	 * Take the caller's pointer away and mark us underway before doing
	 * anything.  The stdwsi closes below are synchronous, and freeing the
	 * last stdwsi can complete a deferred vhost destruction re-entrantly,
	 * issuing PROTOCOL_DESTROY and with it a nested destroy attempt on
	 * this same lsp; it must see this stuff already cleared and leave the
	 * outer call to finish and free lsp
	 */
	*_lsp = NULL;

	if (lsp->destroying)
		return;

	/* its stdwsi and timers are on info.tsi */
	lws_service_assert_loop_thread(lsp->info.vh->context, lsp->info.tsi);

	lsp->destroying = 1;

	if (lsp->hJob) {
		CloseHandle(lsp->hJob);
		lsp->hJob = NULL;
	}

	if (lsp->hPC) {
		HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
		PFN_CLOSE_PSEUDO_CONSOLE pClosePseudoConsole = NULL;
		if (hKernel32) {
			pClosePseudoConsole = (PFN_CLOSE_PSEUDO_CONSOLE)GetProcAddress(hKernel32, "ClosePseudoConsole");
			if (pClosePseudoConsole)
				pClosePseudoConsole(lsp->hPC);
		}
		lsp->hPC = NULL;
	}

	/* close our side of the pipes: stdin:w, stdout:r, stderr:r */

	for (n = 0; n < 3; n++)
		if (lsp->pipe_fds[n][n == 0]) {
			CloseHandle(lsp->pipe_fds[n][n == 0]);
			lsp->pipe_fds[n][n == 0] = NULL;
		}

	for (n = 0; n < 3; n++) {
		if (!lsp->stdwsi[n])
			continue;

		lwsl_notice("%s: closing stdwsi %d\n", __func__, n);
		wsi = lsp->stdwsi[n];
		/* we closed the pipe above; stop the wsi close doing it again */
		wsi->io->desc.filefd = NULL;
		/*
		 * Close synchronously; lws_spawn_stdwsi_closed() is called
		 * back during this and clears lsp->stdwsi[n] itself if it
		 * identifies us
		 */
		lws_set_timeout(wsi, 1, LWS_TO_KILL_SYNC);
		if (lsp->stdwsi[n] == wsi)
			lsp->stdwsi[n] = NULL;
	}

	lws_dll2_remove(&lsp->dll);

	/* in case anything got scheduled again during the closes above */
	lws_sul_cancel(&lsp->sul);
	lws_sul_cancel(&lsp->sul_reap);
	lws_sul_cancel(&lsp->sul_poll);

	if (lsp->child_pid) {
		CloseHandle(lsp->child_pid);
		lsp->child_pid = NULL;
	}

	lwsl_warn("%s: deleting lsp\n", __func__);

	lws_free(lsp);
}

int
lws_spawn_reap(struct lws_spawn_piped *lsp)
{
	lws_spawn_resource_us_t res = { };
	void *opaque = lsp->info.opaque;
	lsp_cb_t cb = lsp->info.reap_cb;
	PROCESS_MEMORY_COUNTERS pmc;
	struct _lws_siginfo_t lsi;
	ULARGE_INTEGER uli;
	FILETIME ftk, ftu;
	int got_cpu = 0;
	DWORD ex;

	if (!lsp->child_pid)
		return 0;

	if (!GetExitCodeProcess(lsp->child_pid, &ex)) {
               lwsl_notice("%s: GetExitCodeProcess failed, GetLastError: 0x%lx\n", __func__, (unsigned long)GetLastError());
		return 0;
	}

	/* nonzero = success */

	if (ex == STILL_ACTIVE) {
		lwsl_notice("%s: still active\n", __func__);
		return 0;
	}

	/* mark the earliest time we knew he had gone */
	if (!lsp->reaped) {
		lsp->reaped = lws_now_usecs();

		/*
		 * Switch the timeout to restrict the amount of grace time
		 * to drain stdwsi
		 */

		lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
				 &lsp->sul, lws_spawn_timeout,
				 5 * LWS_US_PER_SEC);
	}

	/*
	 * Stage finalizing our reaction to the process going down until the
	 * stdwsi flushed whatever is in flight and all noticed they were
	 * closed.  For that reason, each stdwsi close must call lws_spawn_reap
	 * to check if that was the last one and we can proceed with the reap.
	 */

	if (!lsp->ungraceful && lsp->pipes_alive) {
		lwsl_notice("%s: stdwsi alive, not reaping\n", __func__);
		return 0;
	}

	/* we reached the reap point, no need for timeout wait */

	lws_sul_cancel(&lsp->sul);

	/*
	 * All the stdwsi went down, nothing more is coming... it's over
	 * Collect the final information and then reap the dead process
	 */

	/*
	 * The job holds the child and everything it started, eg, the compilers
	 * under a build tool, so its accounting is the cpu time of the whole
	 * tree.  The child's own times leave all of those out.
	 */

	if (lsp->hJob) {
		JOBOBJECT_BASIC_ACCOUNTING_INFORMATION jbai;

		if (QueryInformationJobObject(lsp->hJob,
					      JobObjectBasicAccountingInformation,
					      &jbai, sizeof(jbai), NULL)) {
			/* both in 100ns units */
			lsp->res.us_cpu_user = (uint64_t)jbai.TotalUserTime.QuadPart / 10;
			lsp->res.us_cpu_sys = (uint64_t)jbai.TotalKernelTime.QuadPart / 10;
			got_cpu = 1;
		}
	}

	if (!got_cpu && GetProcessTimes(lsp->child_pid, &lsp->ft_create,
					&lsp->ft_exit, &ftk, &ftu)) {
		uli.LowPart = ftu.dwLowDateTime;
		uli.HighPart = ftu.dwHighDateTime;
		lsp->res.us_cpu_user = uli.QuadPart / 10;

		uli.LowPart = ftk.dwLowDateTime;
		uli.HighPart = ftk.dwHighDateTime;
		lsp->res.us_cpu_sys = uli.QuadPart / 10;
	}

	/*
	 * Likewise the job's peak is of the memory committed by the whole
	 * tree at once, not of its biggest process
	 */

	if (lsp->hJob) {
		JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
		if (QueryInformationJobObject(lsp->hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli), NULL))
			lsp->res.peak_mem_rss = (uint64_t)jeli.PeakJobMemoryUsed;
	} else if (GetProcessMemoryInfo(lsp->child_pid, &pmc, sizeof(pmc)))
		lsp->res.peak_mem_rss = pmc.PeakWorkingSetSize;

	lsi.retcode = 0x10000 | (int)ex;
	lwsl_notice("%s: process exit 0x%x\n", __func__, lsi.retcode);
	CloseHandle(lsp->child_pid);
	lsp->child_pid = NULL;

	res = lsp->res;
	if (lsp->info.res)
		*lsp->info.res = res;

	/* destroy the lsp itself first (it's freed and plsp set NULL */

	if (lsp->info.plsp)
		lws_spawn_piped_destroy(lsp->info.plsp);

	/* then do the parent callback informing it's destroyed */

	if (cb)
		cb(opaque, &res, &lsi, 0);

	lwsl_notice("%s: completed reap\n", __func__);

	return 1; /* was reaped */
}

int
lws_spawn_piped_kill_child_process(struct lws_spawn_piped *lsp)
{
	if (!lsp->child_pid)
		return 1;

	lsp->ungraceful = 1; /* don't wait for flushing, just kill it */

	lwsl_info("%s: calling TerminateProcess on child pid\n", __func__);
       if (!TerminateProcess(lsp->child_pid, 252)) {
               lwsl_warn("%s: TerminateProcess failed: 0x%lx\n", __func__, (unsigned long)GetLastError());
               return 0;
       }

	return 0;
}

/*
 * The stdwsi have a pipe HANDLE rather than a POSIX fd, so the protocol
 * callback cannot read the data himself on Windows.  We are the only one
 * who knows the handle, so read what is available (the pipes are
 * PIPE_NOWAIT) and pass it to the protocol callback in `in` / `len`, the
 * same shape as an LWS_CALLBACK_RAW_RX delivery.
 */
static void
spawn_pipe_deliver(struct lws *wsi, HANDLE h)
{
	char buf[4096];
	DWORD br = 0;

	if (!ReadFile(h, buf, (DWORD)sizeof(buf), &br, NULL) || !br)
		return;

	wsi->a.protocol->callback(wsi, LWS_CALLBACK_RAW_RX_FILE,
				  wsi->user_space, buf, (size_t)br);
}

static void
windows_pipe_poll_hack(lws_sorted_usec_list_t *sul)
{
	struct lws_spawn_piped *lsp = lws_container_of(sul,
					struct lws_spawn_piped, sul_poll);
	struct lws *wsi, *wsi1;
	DWORD br;
	char c;

	/*
	 * Do it first, we know lsp exists and if it's destroyed inbetweentimes,
	 * it will already have cancelled this
	 */

	lws_sul_schedule(lsp->context, 0, &lsp->sul_poll,
			 windows_pipe_poll_hack, 50 * LWS_US_PER_MS);

	if (lsp->child_pid) {
		DWORD ex = STILL_ACTIVE;
		if (GetExitCodeProcess(lsp->child_pid, &ex) && ex != STILL_ACTIVE) {
			if (lsp->hPC) {
				HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
				PFN_CLOSE_PSEUDO_CONSOLE pClosePseudoConsole = NULL;
				if (hKernel32) {
					pClosePseudoConsole = (PFN_CLOSE_PSEUDO_CONSOLE)GetProcAddress(hKernel32, "ClosePseudoConsole");
					if (pClosePseudoConsole)
						pClosePseudoConsole(lsp->hPC);
				}
				lsp->hPC = NULL;
			}
		}
	}

	wsi = lsp->stdwsi[LWS_STDOUT];
	wsi1 = lsp->stdwsi[LWS_STDERR];
	if (wsi && lsp->pipe_fds[LWS_STDOUT][0] != NULL) {
		if (!PeekNamedPipe(lsp->pipe_fds[LWS_STDOUT][0], &c, 1, &br,
				   NULL, NULL)) {
			struct lws *wsi2 = lsp->stdwsi[LWS_STDIN];

			// lwsl_notice("%s: stdout pipe errored\n", __func__);

			/*
			 * Everything that touches lsp has to happen before
			 * the synchronous closes, since those reach user code
			 * that is entitled to destroy the lsp
			 */

			CloseHandle(wsi->io->desc.filefd);
			wsi->io->desc.filefd = NULL;
			lsp->pipe_fds[LWS_STDOUT][0] = NULL;
			lsp->stdwsi[LWS_STDOUT] = NULL;

			if (wsi2) {
				lwsl_info("%s: closing stdin from stdout close\n",
					  __func__);
				CloseHandle(wsi2->io->desc.filefd);
				wsi2->io->desc.filefd = NULL;
				lsp->stdwsi[LWS_STDIN] = NULL;
				lsp->pipe_fds[LWS_STDIN][1] = NULL;
			}

			lws_set_timeout(wsi, 1, LWS_TO_KILL_SYNC);
			if (wsi2)
				lws_set_timeout(wsi2, 1, LWS_TO_KILL_SYNC);

			/*
			 * lsp is very possibly destroyed by here... a
			 * still-extant stderr is handled on the next tick
			 */

			return;
		}

		if (br) {
			/*
			 * This dispatches LWS_CALLBACK_RAW_RX_FILE into user
			 * or plugin code synchronously, which very commonly
			 * responds by destroying the lsp (freeing it, and
			 * closing wsi1 with it).  So it must be the last thing
			 * we do with either this tick... stderr, if any, is
			 * picked up on the next one.
			 */

			spawn_pipe_deliver(wsi, lsp->pipe_fds[LWS_STDOUT][0]);

			return;
		}
	}

	if (wsi1 && lsp->pipe_fds[LWS_STDERR][0]) {
		if (!PeekNamedPipe(lsp->pipe_fds[LWS_STDERR][0], &c, 1, &br,
				   NULL, NULL)) {

                       lwsl_info("%s: stderr pipe errored\n", __func__);
			CloseHandle(wsi1->io->desc.filefd);
			wsi1->io->desc.filefd = NULL;
			lsp->stdwsi[LWS_STDERR] = NULL;
			lsp->pipe_fds[LWS_STDERR][0] = NULL;

			lws_set_timeout(wsi1, 1, LWS_TO_KILL_SYNC);

			/*
			 * lsp may have been destroyed above... nothing may
			 * touch it after this point
			 */
		} else if (br)
			spawn_pipe_deliver(wsi1, lsp->pipe_fds[LWS_STDERR][0]);
	}
}



/*
 * CreateProcess() takes a single command-line string and re-splits it, so the
 * argv vector has to be re-quoted here or an element containing a space
 * silently becomes several arguments.  Worse, with lpApplicationName NULL
 * Windows also guesses at where the program name ends, so an unquoted
 * "C:\Program Files\x\y.exe" makes it try "C:\Program.exe" first (CWE-428).
 *
 * Quote per the CommandLineToArgvW() rules that the CRT's argv parser uses:
 * everything is wrapped in "", an embedded " becomes \", and a run of
 * backslashes is doubled only when it is followed by a " (including the
 * closing one we add).  Returns a heap buffer (CreateProcessA may write to
 * it), or NULL.
 */

static char *
lws_spawn_cmdline(const char * const *argv)
{
	size_t size = 1;
	char *cli, *p;
	int n;

	for (n = 0; argv[n]; n++)
		/* worst case: every char doubled, plus "" and a separator */
		size += (2 * strlen(argv[n])) + 3;

	if (!n)
		return NULL;

	cli = lws_malloc(size, __func__);
	if (!cli)
		return NULL;

	p = cli;

	for (n = 0; argv[n]; n++) {
		const char *s = argv[n];

		if (n)
			*p++ = ' ';

		*p++ = '"';

		while (1) {
			size_t bs = 0;

			while (*s == '\\') {
				bs++;
				s++;
			}

			if (!*s) {
				/* they precede the closing quote */
				while (bs--) {
					*p++ = '\\';
					*p++ = '\\';
				}
				break;
			}

			if (*s == '"') {
				while (bs--) {
					*p++ = '\\';
					*p++ = '\\';
				}
				*p++ = '\\';
				*p++ = '"';
			} else {
				while (bs--)
					*p++ = '\\';
				*p++ = *s;
			}

			s++;
		}

		*p++ = '"';
	}

	*p = '\0';

	return cli;
}

/*
 * lpEnvironment wants a single block of NUL-separated "NAME=value" strings
 * terminated by an additional NUL.  Returns NULL if there is no env_array, in
 * which case the child inherits ours.
 */

static char *
lws_spawn_envblock(const char * const *env_array)
{
	size_t size = 1;
	char *eb, *p;
	int n;

	if (!env_array || !env_array[0])
		return NULL;

	for (n = 0; env_array[n]; n++)
		size += strlen(env_array[n]) + 1;

	eb = lws_malloc(size, __func__);
	if (!eb)
		return NULL;

	p = eb;
	for (n = 0; env_array[n]; n++) {
		size_t l = strlen(env_array[n]) + 1;

		memcpy(p, env_array[n], l);
		p += l;
	}

	*p = '\0';

	return eb;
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
	struct lws_spawn_piped *lsp;
	char *cli = NULL, *envb = NULL;
	PROCESS_INFORMATION pi;
	SECURITY_ATTRIBUTES sa;
	STARTUPINFO si;
	int n;

	if (i->chroot_path) {
		/*
		 * There is no equivalent on this platform; silently ignoring
		 * a confinement request would be worse than refusing it
		 */
		lwsl_err("%s: chroot_path is not supported on windows\n",
			 __func__);

		return NULL;
	}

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
	if (!lsp) {
		lwsl_err("%s: OOM\n", __func__);
		return NULL;
	}

	/* wholesale take a copy of info */
	lsp->info = *i;
	lsp->context = context;
	lsp->reap_retry_budget = 20;

	/*
	 * Prepare the stdin / out / err pipes
	 */

	for (n = 0; n < 3; n++) {
		lsp->pipe_fds[n][0] = NULL;
		lsp->pipe_fds[n][1] = NULL;
	}

	/* create pipes for [stdin|stdout] and [stderr] */

	memset(&sa, 0, sizeof(sa));
	sa.nLength = sizeof(SECURITY_ATTRIBUTES);
	sa.bInheritHandle = TRUE; /* inherit the pipes */
	sa.lpSecurityDescriptor = NULL;

	for (n = 0; n < 3; n++) {
		if (i->pty_mode && n == LWS_STDERR) {
			/* fuse stderr to stdout for pty */
			lsp->pipe_fds[n][0] = NULL;
			lsp->pipe_fds[n][1] = lsp->pipe_fds[LWS_STDOUT][1];
		} else {
			DWORD waitmode = PIPE_NOWAIT;

			if (!CreatePipe(&lsp->pipe_fds[n][0], &lsp->pipe_fds[n][1],
					&sa, 0)) {
				lwsl_err("%s: CreatePipe() failed\n", __func__);
				goto bail1;
			}

			if (n != LWS_STDIN)
				SetNamedPipeHandleState(lsp->pipe_fds[n][0], &waitmode, NULL, NULL);

			/*
			 * Don't inherit the pipe side that belongs to the
			 * parent.  If this does not take effect, the child
			 * holds the write end of its own stdin and so never
			 * sees EOF on it, and hangs forever.
			 */

			if (!SetHandleInformation(lsp->pipe_fds[n][!n],
						  HANDLE_FLAG_INHERIT, 0)) {
				lwsl_err("%s: SetHandleInformation() failed "
					 "0x%lx\n", __func__,
					 (unsigned long)GetLastError());
				goto bail1;
			}
		}
	}

	/* create wsis for each stdin/out/err fd */

	for (n = 0; n < 3; n++) {
		lsp->stdwsi[n] = lws_create_basic_wsi(i->vh->context, i->tsi,
					  i->ops ? i->ops : &role_ops_raw_file);
		if (!lsp->stdwsi[n]) {
			lwsl_err("%s: unable to create lsp stdwsi\n", __func__);
			goto bail2;
		}

                __lws_lc_tag(i->vh->context, &i->vh->context->lcg[LWSLCG_WSI],
                	     &lsp->stdwsi[n]->lc, "nspawn-stdwsi-%d", n);

		lsp->stdwsi[n]->io->lsp_channel = n;
		lws_vhost_bind_wsi(i->vh, lsp->stdwsi[n]);
		lsp->stdwsi[n]->a.protocol = pcol;
		lsp->stdwsi[n]->a.opaque_user_data = i->opaque;

		if (!lsp->pipe_fds[n][!n])
			continue;

		lsp->stdwsi[n]->io->desc.filefd = lsp->pipe_fds[n][!n];

		lws_dll2_remove(&lsp->stdwsi[n]->pre_natal);

		lwsl_debug("%s: lsp stdwsi %p: pipe idx %d -> fd %p / %p\n",
			   __func__, lsp->stdwsi[n], n,
			   lsp->pipe_fds[n][!!(n == 0)],
			   lsp->pipe_fds[n][!(n == 0)]);

#if 0

		/* read side is 0, stdin we want the write side, others read */

		lsp->stdwsi[n]->io->desc.filefd = lsp->pipe_fds[n][!!(n == 0)];
		if (fcntl(lsp->pipe_fds[n][!!(n == 0)], F_SETFL, O_NONBLOCK) < 0) {
			lwsl_err("%s: setting NONBLOCK failed\n", __func__);
			goto bail2;
		}
#endif
	}

	// lwsl_notice("%s: pipe handles in %p, out %p, err %p\n", __func__,
	//	   lsp->stdwsi[LWS_STDIN]->io->desc.sockfd,
	//	   lsp->stdwsi[LWS_STDOUT]->io->desc.sockfd,
	//	   lsp->stdwsi[LWS_STDERR]->io->desc.sockfd);

	/*
	 * Windows nonblocking pipe handling is a mess that is unable
	 * to interoperate with WSA-based wait as far as I can tell.
	 *
	 * Let's set up a sul to poll the pipes and synthesize the
	 * protocol callbacks if anything coming.
	 */
	lws_sul_schedule(context, 0, &lsp->sul_poll, windows_pipe_poll_hack,
			 50 * LWS_US_PER_MS);


	/*
	 * Windows wants a single string commandline... quote it properly and
	 * size the buffer from the arguments, rather than truncate into a
	 * fixed one (which would hand CreateProcess a mangled program name)
	 */

	cli = lws_spawn_cmdline(i->exec_array);
	if (!cli) {
		lwsl_err("%s: unable to create command line\n", __func__);
		goto bail3;
	}

	envb = lws_spawn_envblock(i->env_array);
	if (i->env_array && i->env_array[0] && !envb) {
		lwsl_err("%s: unable to create environment block\n", __func__);
		goto bail3;
	}

	STARTUPINFOEXA siex;
	STARTUPINFOA *psi;
	HMODULE hKernel32;
	PFN_CREATE_PSEUDO_CONSOLE pCreatePseudoConsole = NULL;
	PFN_INITIALIZE_PROC_THREAD_ATTRIBUTE_LIST pInitializeProcThreadAttributeList = NULL;
	PFN_UPDATE_PROC_THREAD_ATTRIBUTE pUpdateProcThreadAttribute = NULL;
	PFN_DELETE_PROC_THREAD_ATTRIBUTE_LIST pDeleteProcThreadAttributeList = NULL;
	SIZE_T attr_list_size = 0;
	DWORD creation_flags = CREATE_SUSPENDED;
	int pty_active = 0;

	memset(&pi, 0, sizeof(pi));
	memset(&si, 0, sizeof(si));
	memset(&siex, 0, sizeof(siex));

	hKernel32 = GetModuleHandleW(L"kernel32.dll");
	if (hKernel32) {
		pCreatePseudoConsole = (PFN_CREATE_PSEUDO_CONSOLE)GetProcAddress(hKernel32, "CreatePseudoConsole");
		pInitializeProcThreadAttributeList = (PFN_INITIALIZE_PROC_THREAD_ATTRIBUTE_LIST)GetProcAddress(hKernel32, "InitializeProcThreadAttributeList");
		pUpdateProcThreadAttribute = (PFN_UPDATE_PROC_THREAD_ATTRIBUTE)GetProcAddress(hKernel32, "UpdateProcThreadAttribute");
		pDeleteProcThreadAttributeList = (PFN_DELETE_PROC_THREAD_ATTRIBUTE_LIST)GetProcAddress(hKernel32, "DeleteProcThreadAttributeList");
	}

	if (i->pty_mode) {
		if (pCreatePseudoConsole && pInitializeProcThreadAttributeList && pUpdateProcThreadAttribute && pDeleteProcThreadAttributeList) {
			COORD size;
			size.X = 80;
			size.Y = 24;

			if (pCreatePseudoConsole(size, lsp->pipe_fds[LWS_STDIN][0], lsp->pipe_fds[LWS_STDOUT][1], 0, &lsp->hPC) == S_OK) {
				pty_active = 1;
				siex.StartupInfo.cb = sizeof(STARTUPINFOEXA);
				pInitializeProcThreadAttributeList(NULL, 1, 0, &attr_list_size);
				siex.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)lws_malloc(attr_list_size, "ptyattr");
				pInitializeProcThreadAttributeList(siex.lpAttributeList, 1, 0, &attr_list_size);
				pUpdateProcThreadAttribute(siex.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, lsp->hPC, sizeof(HPCON), NULL, NULL);
			}
		}
	}

	if (pty_active) {
		psi = (STARTUPINFOA *)&siex;
		creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
	} else {
		si.cb = sizeof(STARTUPINFOA);
		psi = (STARTUPINFOA *)&si;
	}

	if (!pty_active) {
		/*
		 * bInheritHandles must be TRUE for the stdio handles below to
		 * reach the child, but on its own that duplicates *every*
		 * inheritable handle in the process into him... including the
		 * parent ends of any other spawn that is live at the same
		 * time, letting one child read or corrupt another's stdio.
		 *
		 * Restrict the inheritance to just this child's three handles.
		 */

		if (pInitializeProcThreadAttributeList &&
		    pUpdateProcThreadAttribute &&
		    pDeleteProcThreadAttributeList) {
			HANDLE hl[3];

			hl[0] = lsp->pipe_fds[LWS_STDIN][0];
			hl[1] = lsp->pipe_fds[LWS_STDOUT][1];
			hl[2] = lsp->pipe_fds[LWS_STDERR][1];

			pInitializeProcThreadAttributeList(NULL, 1, 0,
							   &attr_list_size);
			siex.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)
					lws_malloc(attr_list_size, "hlattr");
			if (siex.lpAttributeList &&
			    pInitializeProcThreadAttributeList(
					siex.lpAttributeList, 1, 0,
					&attr_list_size) &&
			    pUpdateProcThreadAttribute(siex.lpAttributeList, 0,
					PROC_THREAD_ATTRIBUTE_HANDLE_LIST, hl,
					sizeof(hl), NULL, NULL)) {
				siex.StartupInfo.cb = sizeof(siex);
				psi = (STARTUPINFOA *)&siex;
				creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
			} else {
				lwsl_warn("%s: no handle list: 0x%lx\n",
					  __func__,
					  (unsigned long)GetLastError());
				if (siex.lpAttributeList) {
					lws_free(siex.lpAttributeList);
					siex.lpAttributeList = NULL;
				}
			}
		}

		psi->hStdInput	= lsp->pipe_fds[LWS_STDIN][0];
		psi->hStdOutput	= lsp->pipe_fds[LWS_STDOUT][1];
		psi->hStdError	= lsp->pipe_fds[LWS_STDERR][1];
		psi->dwFlags	= STARTF_USESTDHANDLES;
		creation_flags |= CREATE_NO_WINDOW;
	}
	psi->wShowWindow	= TRUE;

	/*
	 * lpEnvironment NULL would give the child the whole server
	 * environment (secrets included) and none of the variables the caller
	 * prepared; lpCurrentDirectory NULL would ignore i->wd
	 */

	if (!CreateProcessA(NULL, cli, NULL, NULL, TRUE, creation_flags, envb,
			    i->wd, psi, &pi)) {
		lwsl_err("%s: CreateProcess failed 0x%lx\n", __func__,
				(unsigned long)GetLastError());
		if (siex.lpAttributeList) {
			pDeleteProcThreadAttributeList(siex.lpAttributeList);
			lws_free(siex.lpAttributeList);
			siex.lpAttributeList = NULL;
		}
		goto bail3;
	}

	if (siex.lpAttributeList) {
		pDeleteProcThreadAttributeList(siex.lpAttributeList);
		lws_free(siex.lpAttributeList);
		siex.lpAttributeList = NULL;
	}

	lws_free_set_NULL(cli);
	if (envb)
		lws_free_set_NULL(envb);

	/*
	 * Only now there is a child can the stdwsi become children of the
	 * opt_parent wsi: the unwinding below frees them directly, and so must
	 * never find them on its list of children, where its close would walk
	 * over them after they were freed.
	 */

	if (i->opt_parent)
		for (n = 0; n < 3; n++) {
			lsp->stdwsi[n]->parent = i->opt_parent;
			lws_dll2_add_head(&lsp->stdwsi[n]->sibling_list,
					  &i->opt_parent->child_list_owner);
		}

	lsp->child_pid = pi.hProcess;
	lsp->hJob = CreateJobObjectW(NULL, NULL);
	if (lsp->hJob) {
		JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
		memset(&jeli, 0, sizeof(jeli));
		jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
		if (!SetInformationJobObject(lsp->hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)))
			lwsl_warn("%s: SetInformationJobObject failed\n", __func__);
		else
			AssignProcessToJobObject(lsp->hJob, pi.hProcess);
	}

	ResumeThread(pi.hThread);
	CloseHandle(pi.hThread);

	lwsl_notice("%s: lsp %p spawned PID %d\n", __func__, lsp, (int)(intptr_t)lsp->child_pid);

	lws_sul_schedule(context, i->tsi, &lsp->sul, lws_spawn_timeout,
			 i->timeout_us ? i->timeout_us : 300 * LWS_US_PER_SEC);

	/*
	 *  close:                stdin:r, stdout:w, stderr:w
	 */
	for (n = 0; n < 3; n++) {
		if (lsp->pipe_fds[n][n != 0] && (!i->pty_mode || n != LWS_STDERR))
			CloseHandle(lsp->pipe_fds[n][n != 0]);
	}

	lsp->pipes_alive = i->pty_mode ? 2 : 3;
	lsp->created = lws_now_usecs();

	if (i->owner)
		lws_dll2_add_head(&lsp->dll, i->owner);

	if (i->timeout_us)
		lws_sul_schedule(context, i->tsi, &lsp->sul,
				 lws_spawn_timeout, i->timeout_us);

       if (i->plsp)
               *(i->plsp) = lsp;

	return lsp;

bail3:

	lws_sul_cancel(&lsp->sul_poll);

	/*
	 * Unlike unix, the stdwsi are never inserted into pt->fds here, so
	 * there is nothing to remove from there; bail2 frees them.  (The old
	 * code indexed the 3-entry stdwsi[] with the argv element count and
	 * so passed adjacent pipe HANDLEs as struct lws *.)
	 */

bail2:
	/*
	 * __lws_free_wsi() unbinds the vhost, under the context lock, and
	 * resets the wsi, which changes the pt's sul lists, under the pt
	 * lock: context lock, then pt lock, as close does.  The
	 * stdwsi are nobody's children yet, that waits for the process to
	 * have been created, so nothing else can be holding on to them.
	 */

	lws_context_lock(context, __func__);
	lws_pt_lock(&context->pt[(int)i->tsi], __func__);
	for (n = 0; n < 3; n++)
		if (lsp->stdwsi[n])
			__lws_free_wsi(lsp->stdwsi[n]);
	lws_pt_unlock(&context->pt[(int)i->tsi]);
	lws_context_unlock(context);

bail1:
	/*
	 * These are HANDLEs, ie pointers: unset ones are NULL, and "NULL >= 0"
	 * is true, so the old test closed handles that were never created.
	 * In pty mode, stderr's write end is an alias of stdout's and must not
	 * be closed twice, the same way the success path above already avoids.
	 */

	for (n = 0; n < 3; n++) {
		if (lsp->pipe_fds[n][0]) {
			CloseHandle(lsp->pipe_fds[n][0]);
			lsp->pipe_fds[n][0] = NULL;
		}
		if (lsp->pipe_fds[n][1] &&
		    (!i->pty_mode || n != LWS_STDERR)) {
			CloseHandle(lsp->pipe_fds[n][1]);
			lsp->pipe_fds[n][1] = NULL;
		}
	}

	if (cli)
		lws_free(cli);
	if (envb)
		lws_free(envb);

	lws_free(lsp);

	lwsl_err("%s: failed\n", __func__);

	return NULL;
}

int
lws_spawn_get_stdwsi_open_count(struct lws_spawn_piped *lsp)
{
	return lsp->pipes_alive;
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
	 * A protocol handler that finds its lsp through the pointer it gave
	 * as info.plsp gets NULL here when the close is the one issued by
	 * lws_spawn_piped_destroy() itself: that clears the pointer before
	 * closing the stdwsi synchronously, and clears lsp->stdwsi[] itself
	 * afterwards.  Nothing to do then.
	 *
	 * (A wsi not found in lsp->stdwsi[] below is a different case and
	 * must still count: the pipe poll hack clears the slot before it
	 * closes the wsi, and the reap depends on pipes_alive reaching 0.)
	 */
	if (!lsp)
		return 0;

	lsp->pipes_alive--;
       lwsl_wsi_warn(wsi, "stdxxx down: pipes alive %d\n", lsp->pipes_alive);
       if (!lsp->pipes_alive && !lsp->destroying) {
               lwsl_wsi_warn(wsi, "Scheduling reap");
		lws_sul_schedule(lsp->info.vh->context, lsp->info.tsi,
				&lsp->sul_reap, lws_spawn_sul_reap, 1);
       }

	for (n = 0; n < 3; n++)
               if (lsp->stdwsi[n] == wsi) {
                       lwsl_wsi_warn(wsi, "Identified stxxx wsi in lsp");
			lsp->stdwsi[n] = NULL;
                       return !!lsp->pipes_alive;
               }

       lwsl_wsi_warn(wsi, "!!! unable to find stdwsi in lsp %p", lsp);

	return !!lsp->pipes_alive;
}

int
lws_spawn_cgroup_admin_init(const char *toplevel_name, const char *username, const char *groupname)
{
	return 1; /* Not supported on this platform */
}

int
lws_spawn_get_stdfd(struct lws *wsi)
{
	return wsi->io->lsp_channel;
}

lws_filefd_type
lws_spawn_get_fd_stdxxx(struct lws_spawn_piped *lsp, int std_idx)
{
	assert(std_idx >= 0 && std_idx < 3);

	return (lws_filefd_type)lsp->pipe_fds[std_idx][!!(std_idx == 0)];
}

const char *
lws_spawn_get_cgroup_path(struct lws_spawn_piped *lsp)
{
	return NULL;
}

int
lws_spawn_prepare_self_cgroup(const char *user, const char *group)
{
	return 0;
}
