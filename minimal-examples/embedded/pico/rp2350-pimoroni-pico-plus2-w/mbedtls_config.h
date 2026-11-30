/*
 * mbedtls config for the pico-sdk's mbedtls (3.6), used by lws when built
 * with LWS_DEMO_WITH_OTA.  pico_mbedtls_config.h includes this.
 *
 * Start from mbedtls' own default config and take out what needs an OS or a
 * filesystem, or is for other CPUs.  It's a first pass to get lws tls, jose
 * and OTA working: trim it once it does.
 */

#include "mbedtls/mbedtls_config.h"

/* no filesystem, no bsd sockets / timing of mbedtls' own */
#undef MBEDTLS_FS_IO
#undef MBEDTLS_NET_C
#undef MBEDTLS_TIMING_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_PSA_ITS_FILE_C

/* x86 / via / armv8-a crypto accelerators */
#undef MBEDTLS_AESNI_C
#undef MBEDTLS_AESCE_C
#undef MBEDTLS_PADLOCK_C

/* no dtls in lws' use of mbedtls here */
#undef MBEDTLS_SSL_DTLS_ANTI_REPLAY
#undef MBEDTLS_SSL_DTLS_HELLO_VERIFY
#undef MBEDTLS_SSL_DTLS_CLIENT_PORT_REUSE
#undef MBEDTLS_SSL_PROTO_DTLS

/*
 * Entropy from the rp2350's own sources: pico_mbedtls.c provides
 * mbedtls_hardware_poll() from pico_rand
 */
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT

/* no /dev/urandom etc to seed from at build time either */
#undef MBEDTLS_ENTROPY_NV_SEED

/* not a unix: mbedtls_ms_time() is ours, from the 1MHz system timer */
#define MBEDTLS_PLATFORM_MS_TIME_ALT
