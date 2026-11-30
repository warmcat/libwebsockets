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

/** @file */

#ifndef LIBWEBSOCKET_H_3060898B846849FF9F88F5DB59B5950C
#define LIBWEBSOCKET_H_3060898B846849FF9F88F5DB59B5950C

#ifdef __cplusplus
#include <cstddef>
#include <cstdarg>

extern "C" {
#else
#include <stdarg.h>
#endif

#include "lws_config.h"

#if defined(LWS_HAVE_SYS_TYPES_H) && !defined(LWS_PLAT_BAREMETAL)
#include <sys/types.h>
#endif
#if defined(LWS_HAVE_NET_ETHERNET_H)
#include <net/ethernet.h>
#endif
/* NetBSD */
#if defined(LWS_HAVE_NET_IF_ETHER_H)
#include <net/if_ether.h>
#endif
#if (defined(_WIN32) || defined(__QNX__) || defined(LWS_PLAT_FREERTOS)) && \
    !defined(ETHER_ADDR_LEN)
#define ETHER_ADDR_LEN 6
#endif
#if defined (__sun)
	#include <sys/ethernet.h>
	#if !defined(ETHER_ADDR_LEN) && defined(ETHERADDRL)
		#define ETHER_ADDR_LEN ETHERADDRL
	#endif
#endif
#define LWS_ETHER_ADDR_LEN ETHER_ADDR_LEN

#include <stddef.h>
#include <string.h>
#include <stdlib.h>


/* place for one-shot opaque forward references */

typedef struct lws_context * lws_ctx_t;
struct lws_dsh;

/*
 * CARE: everything using cmake defines needs to be below here
 */

#define LWS_US_PER_SEC ((lws_usec_t)1000000)
#define LWS_MS_PER_SEC ((lws_usec_t)1000)
#define LWS_US_PER_MS ((lws_usec_t)1000)
#define LWS_NS_PER_US ((lws_usec_t)1000)

#define LWS_KI (1024)
#define LWS_MI (LWS_KI * 1024)
#define LWS_GI (LWS_MI * 1024)
#define LWS_TI ((uint64_t)LWS_GI * 1024)
#define LWS_PI ((uint64_t)LWS_TI * 1024)

#define LWS_US_TO_MS(x) ((x + (LWS_US_PER_MS / 2)) / LWS_US_PER_MS)

#define LWS_FOURCC(a, b, c, d) ((a << 24) | (b << 16) | (c << 8) | d)

#if defined(LWS_HAS_INTPTR_T)
#include <stdint.h>
#define lws_intptr_t intptr_t
#else
typedef unsigned long long lws_intptr_t;
#endif

#if defined(WIN32) || defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stddef.h>
#include <basetsd.h>
#include <io.h>
#ifndef _WIN32_WCE
#include <fcntl.h>
#else
#define _O_RDONLY	0x0000
#define O_RDONLY	_O_RDONLY
#endif

typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned short sa_family_t;
#if !defined(LWS_HAVE_SUSECONDS_T)
typedef unsigned int useconds_t;
typedef int suseconds_t;
#endif

#define LWS_INLINE __inline
#define LWS_VISIBLE
#define LWS_WARN_UNUSED_RESULT
#define LWS_WARN_DEPRECATED
#define LWS_FORMAT(string_index)

#if defined(LWS_HAVE_PTHREAD_H)
/*
 * pthreads-win32 defines its own struct timespec unless told the CRT has one
 * https://stackoverflow.com/questions/33557506/timespec-redefinition-error
 */
#if !defined(HAVE_STRUCT_TIMESPEC)
#define HAVE_STRUCT_TIMESPEC
#endif
#include <pthread.h>

#define lws_mutex_t		pthread_mutex_t
#define lws_mutex_init(x)	pthread_mutex_init(&(x), NULL)
#define lws_mutex_destroy(x)	pthread_mutex_destroy(&(x))
#define lws_mutex_lock(x)	pthread_mutex_lock(&(x))
#define lws_mutex_unlock(x)	pthread_mutex_unlock(&(x))

#define lws_tid_t		pthread_t
#define lws_thread_is(x)	pthread_equal(x, pthread_self())
#define lws_thread_id()		pthread_self()

#else
/*
 * Native win32 without an external pthreads: use the win32 slim
 * reader/writer lock, which is header-only, needs no destroy, and lets
 * SMD and async-dns build without pthreads.  Lock must evaluate to 0 on
 * success like the pthreads and freertos flavours.
 */
#define lws_mutex_t		SRWLOCK
#define lws_mutex_init(x)	InitializeSRWLock(&(x))
#define lws_mutex_destroy(x)	((void)(x))
#define lws_mutex_lock(x)	(AcquireSRWLockExclusive(&(x)), 0)
#define lws_mutex_unlock(x)	ReleaseSRWLockExclusive(&(x))

#define lws_tid_t		DWORD
#define lws_thread_is(x)	((x) == GetCurrentThreadId())
#define lws_thread_id()		GetCurrentThreadId()
#endif

#if !defined(LWS_EXTERN) && defined(LWS_BUILDING_SHARED)
#ifdef LWS_DLL
#ifdef LWS_INTERNAL
#define LWS_EXTERN extern __declspec(dllexport)
#else
#define LWS_EXTERN extern __declspec(dllimport)
#endif
#endif
#endif

#if !defined(LWS_INTERNAL) && !defined(LWS_EXTERN)
#define LWS_EXTERN
#define LWS_VISIBLE
#endif

#if !defined(LWS_EXTERN)
#define LWS_EXTERN
#endif

#define LWS_INVALID_FILE INVALID_HANDLE_VALUE
#define LWS_SOCK_INVALID (INVALID_SOCKET)
#define LWS_O_RDONLY _O_RDONLY
#define LWS_O_WRONLY _O_WRONLY
#define LWS_O_CREAT _O_CREAT
#define LWS_O_TRUNC _O_TRUNC

#if (__STDC_VERSION__ < 199901L) && !defined(__func__)
#define __func__ __FUNCTION__
#endif

#define LWS_POSIX_LENGTH_CAST(x) (unsigned int)(x)

#else /* NOT WIN32 */
#include <unistd.h>

#if defined (LWS_PLAT_FREERTOS)
#if defined(LWS_ESP_PLATFORM)
/* ESP-IDF puts the FreeRTOS headers under freertos/ */
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#else
#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>
#endif

typedef SemaphoreHandle_t lws_mutex_t;
#define lws_mutex_init(x)	x = xSemaphoreCreateMutex()
#define lws_mutex_destroy(x)	vSemaphoreDelete(x)
#define lws_mutex_lock(x)	(!xSemaphoreTake(x, portMAX_DELAY)) /*0 = OK */
#define lws_mutex_unlock(x)	xSemaphoreGive(x)

#define lws_tid_t		TaskHandle_t
#define lws_thread_is(x)	(x == xTaskGetCurrentTaskHandle())
#define lws_thread_id()		xTaskGetCurrentTaskHandle()
#else

#if defined(LWS_HAVE_PTHREAD_H)
#include <pthread.h>
#include <sys/types.h>

typedef pthread_mutex_t lws_mutex_t;
#define lws_mutex_init(x)	pthread_mutex_init(&(x), NULL)
#define lws_mutex_destroy(x)	pthread_mutex_destroy(&(x))
#define lws_mutex_lock(x)	pthread_mutex_lock(&(x))
#define lws_mutex_unlock(x)	pthread_mutex_unlock(&(x))

#define lws_tid_t		pthread_t
#define lws_thread_is(x)	pthread_equal(x, pthread_self())
#define lws_thread_id()		pthread_self()
#else
/*
 * No threading support on this platform: the lws_mutex_t apis become
 * no-ops so single-threaded builds of SMD and async-dns still work.
 * Lock must evaluate to 0 on success like the other flavours.
 */
typedef char lws_mutex_t;
#define lws_mutex_init(x)	((void)(x))
#define lws_mutex_destroy(x)	((void)(x))
#define lws_mutex_lock(x)	((void)(x), 0)
#define lws_mutex_unlock(x)	((void)(x))

#define lws_tid_t		int
#define lws_thread_is(x)	((void)(x), 1)
#define lws_thread_id()		0
#endif
#endif /* freertos */

#define LWS_POSIX_LENGTH_CAST(x) ((size_t)(x))

#if defined(LWS_HAVE_SYS_CAPABILITY_H) && defined(LWS_HAVE_LIBCAP)
#include <sys/capability.h>
#endif

#if defined(__NetBSD__) || defined(__FreeBSD__) || defined(__QNX__) || defined(__OpenBSD__) || defined(__NuttX__)
#include <sys/socket.h>
#include <netinet/in.h>
#endif

/* Find ETHER_ADDR_LEN on OpenBSD */
#if defined(__OpenBSD__)
#include <net/if_arp.h>
#include <netinet/if_ether.h>
#endif

#define LWS_INLINE inline
#define LWS_O_RDONLY O_RDONLY
#define LWS_O_WRONLY O_WRONLY
#define LWS_O_CREAT O_CREAT
#define LWS_O_TRUNC O_TRUNC

#if !defined(LWS_PLAT_OPTEE) && !defined(OPTEE_TA) && !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL)
#include <poll.h>
#include <netdb.h>
#define LWS_INVALID_FILE -1
#define LWS_SOCK_INVALID (-1)
#else
#define getdtablesize() (30)
#if defined(LWS_PLAT_FREERTOS)
#define LWS_INVALID_FILE NULL
#define LWS_SOCK_INVALID (-1)
#else
#define LWS_INVALID_FILE NULL
#define LWS_SOCK_INVALID (-1)
#endif
#endif

#if defined(__FreeBSD__)
#include <sys/signal.h>
#endif
#if defined(__GNUC__)

/* warn_unused_result attribute only supported by GCC 3.4 or later */
#if __GNUC__ >= 4 || (__GNUC__ == 3 && __GNUC_MINOR__ >= 4)
#define LWS_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#else
#define LWS_WARN_UNUSED_RESULT
#endif

#if defined(LWS_BUILDING_SHARED)
/* this is only set when we're building lws itself shared */
#define LWS_VISIBLE __attribute__((visibility("default")))
#define LWS_EXTERN extern

#else /* not shared */
#if defined(WIN32) || defined(_WIN32) || defined(__MINGW32__)
#define LWS_VISIBLE
#define LWS_EXTERN extern
#else
/*
 * If we explicitly say hidden here, symbols exist as T but
 * cannot be imported at link-time.
 */
#define LWS_VISIBLE
#define LWS_EXTERN
#endif

#endif /* not shared */

#define LWS_WARN_DEPRECATED __attribute__ ((deprecated))
#undef printf
#define LWS_FORMAT(string_index) __attribute__ ((format(printf, string_index, string_index+1)))
#else /* not GNUC */

#define LWS_VISIBLE
#define LWS_WARN_UNUSED_RESULT
#define LWS_WARN_DEPRECATED
#define LWS_FORMAT(string_index)
#if !defined(LWS_EXTERN)
#define LWS_EXTERN extern
#endif
#endif

#if defined(__ANDROID__)
#include <netinet/in.h>
#include <unistd.h>
#endif
#endif

#if defined(_WIN32)
#if defined(LWS_DLL)
#if defined(LWS_INTERNAL)
#define LWS_EXTERN_FOR_DATA extern __declspec(dllexport)
#else
#define LWS_EXTERN_FOR_DATA extern __declspec(dllimport)
#endif
#else
#define LWS_EXTERN_FOR_DATA extern
#endif
#else
#define LWS_EXTERN_FOR_DATA extern
#endif

#ifdef _WIN32
#define random rand
#else
#if !defined(LWS_PLAT_OPTEE)
#include <sys/time.h>
#include <unistd.h>
#endif
#endif

#if defined(LWS_WITH_LIBUV_INTERNAL)
#include <uv.h>

#ifdef LWS_HAVE_UV_VERSION_H
#include <uv-version.h>
#endif

#ifdef LWS_HAVE_NEW_UV_VERSION_H
#include <uv/version.h>
#endif
#endif

#if defined(LWS_WITH_TLS)

#if defined(LWS_WITH_SCHANNEL)
typedef struct lws_tls_schannel_conn SSL;
typedef struct lws_tls_schannel_ctx SSL_CTX;
typedef struct lws_tls_schannel_bio BIO;
typedef struct lws_tls_schannel_x509 X509;

/*
 * These are needed for lws-gen* and other headers that assume OpenSSL types
 * when LWS_WITH_TLS is defined. SChannel implementation of these APIs
 * will need to map these to Windows CryptoAPI/CNG types internally,
 * or we can just treat them as opaque handles here.
 */
typedef void EVP_PKEY_CTX;
typedef void EVP_MD;
typedef void EVP_MD_CTX;
typedef void HMAC_CTX;
typedef void EVP_CIPHER_CTX;
typedef void EVP_CIPHER;
typedef void ENGINE;
typedef void RSA;
typedef void BIGNUM;
typedef void EC_KEY;
typedef void EC_POINT;
typedef void EC_GROUP;
typedef void X509_STORE_CTX;
typedef void X509_VERIFY_PARAM;

#else

#ifdef USE_WOLFSSL
#ifdef USE_OLD_CYASSL
#ifdef _WIN32
/*
 * Include user-controlled settings for windows from
 * <wolfssl-root>/IDE/WIN/user_settings.h
 */
#include <IDE/WIN/user_settings.h>
#include <cyassl/ctaocrypt/settings.h>
#else
#include <cyassl/options.h>
#endif
#include <cyassl/openssl/ssl.h>
#include <cyassl/error-ssl.h>

#else
#ifdef _WIN32
/*
 * Include user-controlled settings for windows from
 * <wolfssl-root>/IDE/WIN/user_settings.h
 */
#include <IDE/WIN/user_settings.h>
#include <wolfssl/wolfcrypt/settings.h>
#else
#include <wolfssl/options.h>
#endif
#include <wolfssl/openssl/ssl.h>
#include <wolfssl/error-ssl.h>
#endif /* not USE_OLD_CYASSL */
#else
#if defined(LWS_WITH_MBEDTLS)
#if defined(LWS_ESP_PLATFORM)
/*
 * this filepath is passed to us but without quotes or <>.  Other FreeRTOS
 * platforms (AMAZON RTOS via MTK_MBEDTLS_CONFIG_FILE, the pico-sdk's
 * pico_mbedtls) pass a usable MBEDTLS_CONFIG_FILE in their build.
 */
#undef MBEDTLS_CONFIG_FILE
#define MBEDTLS_CONFIG_FILE <mbedtls/esp_config.h>
#endif

#if defined(LWS_WITH_TLS)
#include <mbedtls/ssl.h>
#if !defined(LWS_HAVE_MBEDTLS_V4)
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#endif
#include <mbedtls/version.h>

#if !defined(MBEDTLS_PRIVATE)
#define MBEDTLS_PRIVATE(_q) _q
#endif

#if (MBEDTLS_VERSION_MAJOR == 3) && (MBEDTLS_VERSION_MINOR == 0)
#define MBEDTLS_PRIVATE_V30_ONLY(_q) MBEDTLS_PRIVATE(_q)
#else
#define MBEDTLS_PRIVATE_V30_ONLY(_q) _q
#endif

#endif
#elif defined(LWS_WITH_GNUTLS)
#include <gnutls/gnutls.h>
#include <gnutls/crypto.h>
#include <gnutls/abstract.h>
#include <gnutls/x509.h>
#include <netinet/in.h>
#include <unistd.h>
typedef struct gnutls_session_int SSL;
typedef struct lws_tls_gnutls_ctx SSL_CTX;
typedef void BIO;
typedef struct gnutls_x509_crt_int X509;
#elif defined(LWS_WITH_OPENHITLS)
#include <hitls_type.h>
#include <hitls_cert_type.h>
#include <hitls_pki_cert.h>
typedef HITLS_Ctx SSL;
typedef HITLS_Config SSL_CTX;
typedef void BIO;
typedef HITLS_X509_Cert X509;
typedef HITLS_CERT_StoreCtx X509_STORE_CTX;
#else
#include <openssl/ssl.h>
#if !defined(LWS_WITH_MBEDTLS)
#include <openssl/err.h>
#endif
#endif
#endif /* not USE_WOLFSSL */
#endif /* not SCHANNEL */
#endif

/*
 * Helpers for pthread mutex in user code... if lws is built for
 * multiple service threads, these resolve to pthread mutex
 * operations.  In the case LWS_MAX_SMP is 1 (the default), they
 * are all NOPs and no pthread type or api is referenced.
 */

#if LWS_MAX_SMP > 1

#include <pthread.h>

#define lws_pthread_mutex(name) pthread_mutex_t name;

static LWS_INLINE void
lws_pthread_mutex_init(pthread_mutex_t *lock)
{
	pthread_mutex_init(lock, NULL);
}

static LWS_INLINE void
lws_pthread_mutex_destroy(pthread_mutex_t *lock)
{
	pthread_mutex_destroy(lock);
}

static LWS_INLINE void
lws_pthread_mutex_lock(pthread_mutex_t *lock)
{
	pthread_mutex_lock(lock);
}

static LWS_INLINE void
lws_pthread_mutex_unlock(pthread_mutex_t *lock)
{
	pthread_mutex_unlock(lock);
}

#else
#define lws_pthread_mutex(name)
#define lws_pthread_mutex_init(_a)
#define lws_pthread_mutex_destroy(_a)
#define lws_pthread_mutex_lock(_a)
#define lws_pthread_mutex_unlock(_a)
#endif


#define CONTEXT_PORT_NO_LISTEN -1
#define CONTEXT_PORT_NO_LISTEN_SERVER -2

#include <libwebsockets/lws-logs.h>


#include <stddef.h>

#ifndef lws_container_of
#define lws_container_of(P,T,M)	((T *)((char *)(P) - offsetof(T, M)))
#endif
#define LWS_ALIGN_TO(x, bou) x += ((bou) - ((x) % (bou))) % (bou)

struct lws;

/* api change list for user code to test against */

#define LWS_FEATURE_SERVE_HTTP_FILE_HAS_OTHER_HEADERS_ARG

/* the struct lws_protocols has the id field present */
#define LWS_FEATURE_PROTOCOLS_HAS_ID_FIELD

/* you can call lws_get_peer_write_allowance */
#define LWS_FEATURE_PROTOCOLS_HAS_PEER_WRITE_ALLOWANCE

/* extra parameter introduced in 917f43ab821 */
#define LWS_FEATURE_SERVE_HTTP_FILE_HAS_OTHER_HEADERS_LEN

/* File operations stuff exists */
#define LWS_FEATURE_FOPS

/* Mounts have extra no_cache member */
#define LWS_FEATURE_MOUNT_NO_CACHE


#if defined(_WIN32)
#if !defined(LWS_WIN32_HANDLE_TYPES)
typedef SOCKET lws_sockfd_type;
typedef HANDLE lws_filefd_type;
#endif


#define lws_pollfd pollfd
#define LWS_POLLHUP	(POLLHUP)
#define LWS_POLLIN	(POLLRDNORM | POLLRDBAND)
#define LWS_POLLOUT	(POLLWRNORM)

#else


#if defined(LWS_PLAT_FREERTOS)
#include <libwebsockets/lws-freertos.h>
#else
typedef int lws_sockfd_type;
typedef int lws_filefd_type;
#endif

#if defined(LWS_PLAT_OPTEE)
#include <time.h>
struct timeval {
	time_t         	tv_sec;
	unsigned int    tv_usec;
};
#if defined(LWS_WITH_NETWORK)
// #include <poll.h>
#define lws_pollfd pollfd

struct timezone;

int gettimeofday(struct timeval *tv, struct timezone *tz);

    /* Internet address. */
    struct in_addr {
        uint32_t       s_addr;     /* address in network byte order */
    };

typedef unsigned short sa_family_t;
typedef unsigned short in_port_t;
typedef uint32_t socklen_t;

#include <libwebsockets/lws-optee.h>

#if !defined(TEE_SE_READER_NAME_MAX)
           struct addrinfo {
               int              ai_flags;
               int              ai_family;
               int              ai_socktype;
               int              ai_protocol;
               socklen_t        ai_addrlen;
               struct sockaddr *ai_addr;
               char            *ai_canonname;
               struct addrinfo *ai_next;
           };
#endif

ssize_t recv(int sockfd, void *buf, size_t len, int flags);
ssize_t send(int sockfd, const void *buf, size_t len, int flags);
ssize_t read(int fd, void *buf, size_t count);
int getsockopt(int sockfd, int level, int optname,
                      void *optval, socklen_t *optlen);
       int setsockopt(int sockfd, int level, int optname,
                      const void *optval, socklen_t optlen);
int connect(int sockfd, const struct sockaddr *addr,
                   socklen_t addrlen);

#if defined(ESP_PLATFORM)
/* IDF v6 (picolibc) makes errno thread-local; a plain "extern int errno" makes
 * lws objects reference it non-TLS and fail to link ("TLS definition ...
 * mismatches non-TLS reference"). Use the platform's real errno. */
#include <errno.h>
#else
extern int errno;
#endif

uint16_t ntohs(uint16_t netshort);
uint16_t htons(uint16_t hostshort);

int bind(int sockfd, const struct sockaddr *addr,
                socklen_t addrlen);


#define  MSG_NOSIGNAL 0x4000
#define	EAGAIN		11
#define EINTR		4
#define EWOULDBLOCK	EAGAIN
#define	EADDRINUSE	98	
#define INADDR_ANY	0
#define AF_INET		2
#define SHUT_WR 1
#define AF_UNSPEC	0
#define PF_UNSPEC	0
#define SOCK_STREAM	1
#define SOCK_DGRAM	2
# define AI_PASSIVE	0x0001
#define IPPROTO_UDP	17
#define SOL_SOCKET	1
#define SO_SNDBUF	7
#define	EISCONN		106	
#define	EALREADY	114
#define	EINPROGRESS	115
int shutdown(int sockfd, int how);
int close(int fd);
int atoi(const char *nptr);
long long atoll(const char *nptr);

int socket(int domain, int type, int protocol);
       int getaddrinfo(const char *node, const char *service,
                       const struct addrinfo *hints,
                       struct addrinfo **res);

       void freeaddrinfo(struct addrinfo *res);

#if !defined(TEE_SE_READER_NAME_MAX)
struct lws_pollfd
{
        int fd;                     /* File descriptor to poll.  */
        short int events;           /* Types of events poller cares about.  */
        short int revents;          /* Types of events that actually occurred.  */
};
#endif

int poll(struct pollfd *fds, int nfds, int timeout);

#define LWS_POLLHUP (0x18)
#define LWS_POLLIN (1)
#define LWS_POLLOUT (4)
#else
struct lws_pollfd;
struct sockaddr_in;
#endif
#else
#define lws_pollfd pollfd
#define LWS_POLLHUP (POLLHUP | POLLERR)
#define LWS_POLLIN (POLLIN)
#define LWS_POLLOUT (POLLOUT)
#endif
#endif


#if (defined(WIN32) || defined(_WIN32)) && !defined(__MINGW32__)
/* ... */
#define ssize_t SSIZE_T
#endif

#if defined(WIN32) && defined(LWS_HAVE__STAT32I64)
#include <sys/types.h>
#include <sys/stat.h>
#endif

#if defined(LWS_HAVE_STDINT_H)
#include <stdint.h>
#else
#if defined(WIN32) || defined(_WIN32)
/* !!! >:-[  */
typedef __int64 int64_t;
typedef unsigned __int64 uint64_t;
typedef __int32 int32_t;
typedef unsigned __int32 uint32_t;
typedef __int16 int16_t;
typedef unsigned __int16 uint16_t;
typedef unsigned __int8 uint8_t;
#else
typedef unsigned int uint32_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;
#endif
#endif

typedef int64_t lws_usec_t;
typedef unsigned long long lws_filepos_t;
typedef long long lws_fileofs_t;
typedef uint32_t lws_fop_flags_t;

#define lws_concat_temp(_t, _l) (_t + sizeof(_t) - _l)
#define lws_concat_used(_t, _l) (sizeof(_t) - _l)

/** struct lws_pollargs - argument structure for all external poll related calls
 * passed in via 'in' */
struct lws_pollargs {
	lws_sockfd_type fd;	/**< applicable socket descriptor */
	int events;		/**< the new event mask */
	int prev_events;	/**< the previous event mask */
};

#if !defined(LWS_SIZEOFPTR)
#define LWS_SIZEOFPTR ((int)sizeof (void *))
#endif

#if defined(__x86_64__)
#define _LWS_PAD_SIZE 16	/* Intel recommended for best performance */
#else
#define _LWS_PAD_SIZE LWS_SIZEOFPTR   /* Size of a pointer on the target arch */
#endif
#define _LWS_PAD(n) (((n) % _LWS_PAD_SIZE) ? \
		((n) + (_LWS_PAD_SIZE - ((n) % _LWS_PAD_SIZE))) : (n))
/*
 * Headroom lws needs before a buffer passed to lws_write(): the largest ws
 * frame header (10) plus its client-side mask (4), plus 2 for lws-meta, plus
 * the 9-byte h2 DATA frame header that is prepended in place when a ws
 * stream is carried over h2 (RFC 8441).  Without the last term a ws-over-h2
 * frame of 126+ bytes (client) or 64KB+ (server) wrote up to 7 bytes before
 * the caller's buffer.  Pads to 32 on 64-bit.
 */
#define LWS_PRE _LWS_PAD(4 + 10 + 2 + 9)
/* used prior to 1.7 and retained for backward compatibility */
#define LWS_SEND_BUFFER_PRE_PADDING LWS_PRE
#define LWS_SEND_BUFFER_POST_PADDING 0



struct lws_extension; /* needed even with ws exts disabled for create context */
struct lws_token_limits;
struct lws_protocols;
struct lws_context;
struct lws_tokens;
struct lws_vhost;
struct lws;

/* Generic stateful operation return codes */

typedef enum {
	LWS_SRET_OK		= 0,
	LWS_SRET_WANT_INPUT     = (1 << 16),
	LWS_SRET_WANT_OUTPUT    = (1 << 17),
	LWS_SRET_FATAL          = (1 << 18),
	LWS_SRET_NO_FURTHER_IN  = (1 << 19),
	LWS_SRET_NO_FURTHER_OUT = (1 << 20),
	LWS_SRET_AWAIT_RETRY    = (1 << 21),
	LWS_SRET_YIELD          = (1 << 22), /* return to the event loop and continue */
} lws_stateful_ret_t;

/*
 * lws_fx_t is sign-magnitude decimal fixed point: the value is
 * |whole| + |frac| / LWS_FX_FRACTION_MSD, negative if either part is.  In the
 * canonical form that the lws_fx_ apis produce, and that lws_fx_set() makes,
 * a negative value has the sign on both parts, eg, -1.5 is { -1, -50000000 }
 * and -0.5 is { 0, -50000000 }.  lws_fx_mul() and lws_fx_comp() need that
 * form for their operands, so code filling in the parts directly must keep to
 * it.  The apis saturate whole at +/-INT32_MAX rather than overflow.
 */

typedef struct lws_fixed3232 {
	int32_t		whole;	/* signed integer part */
	int32_t		frac;	/* fraction in 1e-8 units, magnitude 0 to
				 * (LWS_FX_FRACTION_MSD - 1), with the same
				 * sign as the value */
} lws_fx_t;

#define LWS_FX_FRACTION_MSD 100000000
#define lws_neg(a) (a->whole < 0 || a->frac < 0)
#define lws_fx_set(a, x, y) { a.whole = x; a.frac = x < 0 ? -y : y; }

/* the magnitude of an lws_fx_t, and its signed value, as binary 32.32 */
#define lws_fix64_abs(a) \
	((((int64_t)a->whole < 0 ? -(int64_t)a->whole : (int64_t)a->whole) << 32) + \
	 (((1ll << 32) * (a->frac < 0 ? -(int64_t)a->frac : (int64_t)a->frac)) / \
						LWS_FX_FRACTION_MSD))
#define lws_fix64(a) (lws_neg(a) ? -lws_fix64_abs(a) : lws_fix64_abs(a))

/*
 * a signed binary 32.32 back to a canonical lws_fx_t, its fraction rounded to
 * the nearest 1e-8 and its whole saturated at +/-INT32_MAX
 */
#define lws_fix3232(a, a64) do { \
		uint64_t _m = (a64) < 0 ? 0ull - (uint64_t)(a64) : \
					  (uint64_t)(a64); \
		uint64_t _w = _m >> 32; \
		int32_t _f = (int32_t)(((uint64_t)LWS_FX_FRACTION_MSD * \
				(_m & 0xffffffffull) + (1ull << 31)) >> 32); \
		if (_f == LWS_FX_FRACTION_MSD) { \
			_f = 0; \
			_w++; \
		} \
		if (_w > (uint64_t)INT32_MAX) \
			_w = (uint64_t)INT32_MAX; \
		a->whole = (int32_t)_w; \
		a->frac = _f; \
		if ((a64) < 0) { \
			a->whole = -a->whole; \
			a->frac = -a->frac; \
		} \
	} while (0)

LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_add(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b);

LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_sub(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b);

LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_mul(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b);

LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_div(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b);

LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_sqrt(lws_fx_t *r, const lws_fx_t *a);

/**
 * lws_fx_sin() - get the sine of a fixed-point angle
 *
 * \param r: result
 * \param a: the angle, in radians
 *
 * Computes sin(\p a) in pure integer arithmetic, so it is usable on targets
 * with no FPU and produces identical results on all platforms.  Accuracy is
 * a few units of the fraction (around 1e-8) for arguments of modest size,
 * degrading slowly with very large angle magnitudes.
 */
LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_sin(lws_fx_t *r, const lws_fx_t *a);

/**
 * lws_fx_cos() - get the cosine of a fixed-point angle
 *
 * \param r: result
 * \param a: the angle, in radians
 *
 * As lws_fx_sin(), but cos(\p a).
 */
LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_cos(lws_fx_t *r, const lws_fx_t *a);

/**
 * lws_fx_tan() - get the tangent of a fixed-point angle
 *
 * \param r: result
 * \param a: the angle, in radians
 *
 * As lws_fx_sin(), but tan(\p a).  Near the poles (odd multiples of π/2) the
 * result is clamped to the largest representable lws_fx_t magnitude.
 */
LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_tan(lws_fx_t *r, const lws_fx_t *a);

/**
 * lws_fx_atan2() - get the angle of a fixed-point vector
 *
 * \param r: result
 * \param y: vector y component
 * \param x: vector x component
 *
 * Computes atan2(\p y, \p x) in radians in the range [-π, π], in pure
 * integer arithmetic as described at lws_fx_sin().  For the undefined case
 * both components are zero, returns 0.
 */
LWS_VISIBLE LWS_EXTERN const lws_fx_t *
lws_fx_atan2(lws_fx_t *r, const lws_fx_t *y, const lws_fx_t *x);

LWS_VISIBLE LWS_EXTERN int
lws_fx_comp(const lws_fx_t *a, const lws_fx_t *b);

LWS_VISIBLE LWS_EXTERN int
lws_fx_roundup(const lws_fx_t *a);

LWS_VISIBLE LWS_EXTERN int
lws_fx_rounddown(const lws_fx_t *a);

LWS_VISIBLE LWS_EXTERN const char *
lws_fx_string(const lws_fx_t *a, char *buf, size_t size);

/*
 * The public api in three tiers, each a meta-header: the substrate both
 * halves stand on, the protocol half, the transport half.  See
 * READMEs/README.sans-io-split.md, "The headers".
 */
#include <libwebsockets/lws-core.h>
#include <libwebsockets/lws-sansio.h>
#include <libwebsockets/lws-io.h>
/*
 * The interface between the halves, the requests sansIO makes of IO: it
 * names types of both, so it comes after them
 */
#include <libwebsockets/lws-io-ops.h>

#ifdef __cplusplus
}
#endif

#endif
