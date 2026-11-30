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

#include "private-lib-core.h"


lws_fop_fd_t IRAM_ATTR
_lws_plat_file_open(const struct lws_plat_file_ops *fops_own,
		    const struct lws_plat_file_ops *fops, const char *filename,
		    const char *vpath, lws_fop_flags_t *flags)
{
	struct stat stat_buf;
	lws_fop_fd_t fop_fd;
	/* the bits above LWS_FOP_FLAGS_MASK are lws' own, not for open() */
	int ret = open(filename, (int)((*flags) & LWS_FOP_FLAGS_MASK), 0664);

	if (ret < 0)
		return NULL;

	if (fstat(ret, &stat_buf) < 0)
		goto bail;

	fop_fd = lws_malloc(sizeof(*fop_fd), "fops open");
	if (!fop_fd)
		goto bail;

	fop_fd->fops = fops;
	fop_fd->fd = ret;
	fop_fd->flags = *flags;
	fop_fd->filesystem_priv = NULL; /* we don't use it */
	fop_fd->pos = 0;
	fop_fd->len = (lws_filepos_t)stat_buf.st_size;

	return fop_fd;

bail:
	close(ret);

	return NULL;
}

int IRAM_ATTR
_lws_plat_file_close(lws_fop_fd_t *fops_fd)
{
	int fd = (*fops_fd)->fd;

	lws_free(*fops_fd);
	*fops_fd = NULL;

	return close(fd);
}

lws_fileofs_t IRAM_ATTR
_lws_plat_file_seek_cur(lws_fop_fd_t fops_fd, lws_fileofs_t offset)
{
	return lseek(fops_fd->fd, (off_t)offset, SEEK_CUR);
}

int IRAM_ATTR
_lws_plat_file_read(lws_fop_fd_t fops_fd, lws_filepos_t *amount,
		    uint8_t *buf, lws_filepos_t len)
{
	ssize_t n;

	n = read(fops_fd->fd, buf, (size_t)len);
	if (n < 0) {
		*amount = 0;
		return -1;
	}
	fops_fd->pos += (lws_filepos_t)n;
	*amount = (lws_filepos_t)n;

	return 0;
}

int IRAM_ATTR
_lws_plat_file_write(lws_fop_fd_t fops_fd, lws_filepos_t *amount,
		     uint8_t *buf, lws_filepos_t len)
{
	ssize_t n;

	n = write(fops_fd->fd, buf, (size_t)len);
	if (n < 0) {
		*amount = 0;
		return -1;
	}
	fops_fd->pos += (lws_filepos_t)n;
	*amount = (lws_filepos_t)n;

	return 0;
}

#if defined(LWS_AMAZON_RTOS)
int
lws_find_string_in_file(const char *filename, const char *string, int stringlen)
{
    return 0;
}
#else

/*
 * string is "user:password", filename names the store (NVS namespace or pico
 * kv namespace) where user is the key whose value is the password
 */

int
lws_find_string_in_file(const char *filename, const char *string, int stringlen)
{
	const char *p = strchr(string, ':'), *q;
	char buf[64], result[64];
	size_t s, gl, rl;
#if !defined(LWS_PICO_PLATFORM)
	nvs_handle nvh;
#endif
	int n;

	if (!p)
		return 0;

	q = string;
	n = 0;
	while ((size_t)n < sizeof(buf) - 1 && q != p)
		buf[n++] = *q++;
	buf[n] = '\0';

	/*
	 * This is reached from HTTP Basic auth with the unauthenticated peer's
	 * credentials... so it must not be able to take the device down, and
	 * it must not leak the stored password by how long it takes to fail.
	 */

#if defined(LWS_PICO_PLATFORM)
	s = sizeof(result) - 1;
	if (lws_plat_kv_get(filename, buf, result, &s))
		return 0;
	/* it may have been stored with its NUL, or without */
	result[s] = '\0';
#else
	/*
	 * NVS_READONLY since we only look things up here; NVS_READWRITE would
	 * create the namespace as a side effect.
	 */

	if (nvs_open(filename, NVS_READONLY, &nvh) != ESP_OK) {
		lwsl_notice("%s: unable to open nvs ns\n", __func__);

		return 0;
	}

	s = sizeof(result);
	n = nvs_get_str(nvh, buf, result, &s);
	nvs_close(nvh);

	if (n != ESP_OK)
		return 0;

	/* nvs_get_str() NUL-terminates, but do not trust it blindly */

	result[sizeof(result) - 1] = '\0';
#endif

	gl = strlen(p + 1);
	rl = strlen(result);

	if (gl != rl)
		return 0;

	return !lws_timingsafe_bcmp(p + 1, result, (uint32_t)rl);
}
#endif

#if !defined(LWS_AMAZON_RTOS)

/* the "files" are blobs in the "lws-station" NVS / kv namespace */

int
lws_plat_write_file(const char *filename, void *buf, size_t len)
{
#if defined(LWS_PICO_PLATFORM)
	int n = lws_plat_kv_set("lws-station", filename, buf, len);
#else
	nvs_handle nvh;
	int n;

	if (nvs_open("lws-station", NVS_READWRITE, &nvh)) {
		lwsl_notice("%s: failed to open nvs\n", __func__);
		return -1;
	}

	n = nvs_set_blob(nvh, filename, buf, len);
	if (n >= 0)
		nvs_commit(nvh);

	nvs_close(nvh);
#endif

	lwsl_notice("%s: wrote %s (%d)\n", __func__, filename, n);

	return n;
}

/* we write vhostname.cert.pem and vhostname.key.pem, 0 return means OK */

int
lws_plat_write_cert(struct lws_vhost *vhost, int is_key, int fd, void *buf,
			size_t len)
{
#if defined(LWS_WITH_TLS)
	const char *name = vhost->tls.cfg_alloc_cert_path;

	if (is_key)
		name = vhost->tls.cfg_key_path;

	return lws_plat_write_file(name, buf, len) < 0;
#else
	(void)vhost;
	(void)is_key;
	(void)fd;
	(void)buf;
	(void)len;

	return 1;
#endif
}

int
lws_plat_read_file(const char *filename, void *buf, size_t len)
{
#if defined(LWS_PICO_PLATFORM)
	size_t s = len;
	int n = lws_plat_kv_get("lws-station", filename, buf, &s);

	if (n) {
		lwsl_notice("%s: %s %s\n", __func__, filename,
			    n > 0 ? "absent" : "too large");
		return -1;
	}

	lwsl_notice("%s: read %s (%d)\n", __func__, filename, (int)s);

	return (int)s;
#else
	nvs_handle nvh;
	size_t s = 0;
	int n = 0;

	/*
	 * One handle only... a second nvs_open() here would overwrite and so
	 * leak this one on every call, until the handle pool is exhausted
	 */

	if (nvs_open("lws-station", NVS_READONLY, &nvh)) {
		lwsl_notice("%s: failed to open nvs\n", __func__);
		return 1;
	}

	if (nvs_get_blob(nvh, filename, NULL, &s) != ESP_OK)
		goto bail;
	if (s > len)
		goto bail;

	n = nvs_get_blob(nvh, filename, buf, &s);

	nvs_close(nvh);

	lwsl_notice("%s: read %s (%d)\n", __func__, filename, (int)s);

	if (n)
		return -1;

	return (int)s;

bail:
	nvs_close(nvh);

	return -1;
#endif
}
#endif /* LWS_AMAZON_RTOS */
