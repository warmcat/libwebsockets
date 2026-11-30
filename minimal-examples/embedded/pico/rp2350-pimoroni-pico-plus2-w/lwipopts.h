/* lwIP options for lws on FreeRTOS (sockets API, select(), loopback pipe) */
#ifndef _LWIPOPTS_H
#define _LWIPOPTS_H

#define NO_SYS				0
#define LWIP_SOCKET			1
#define LWIP_NETCONN			1
#define LWIP_COMPAT_SOCKETS		2	/* functions, not macros: lws has members called connect, poll... */
#define LWIP_POSIX_SOCKETS_IO_NAMES	0
#define LWIP_SOCKET_SELECT		1
#define LWIP_SOCKET_POLL		1
#define LWIP_SO_RCVTIMEO		1
#define LWIP_SO_SNDTIMEO		1
#define LWIP_SO_RCVBUF			1
#define SO_REUSE			1
#define LWIP_TCP_KEEPALIVE		1
#define LWIP_TIMEVAL_PRIVATE		0	/* use newlib's struct timeval */

/*
 * pico_cyw43_arch defines LWIP_PROVIDE_ERRNO on the command line, giving
 * lwIP an errno of its own: lws reads the C library's errno after socket
 * calls, so lwIP must set that one
 */
#undef LWIP_PROVIDE_ERRNO
#define LWIP_ERRNO_STDINCLUDE		1

#define MEM_LIBC_MALLOC			0
#define MEM_ALIGNMENT			4
#define MEM_SIZE			(32 * 1024)
#define MEMP_NUM_TCP_SEG		64
#define MEMP_NUM_ARP_QUEUE		10
#define MEMP_NUM_NETCONN		16
#define MEMP_NUM_TCP_PCB		12
/* lws' pipe, dns, ntp, dhcp client, and as an AP, dhcp server + dns */
#define MEMP_NUM_UDP_PCB		12
#define MEMP_NUM_SYS_TIMEOUT		(LWIP_NUM_SYS_TIMEOUT_INTERNAL + 4)
#define PBUF_POOL_SIZE			24

#define LWIP_ARP			1
#define LWIP_ETHERNET			1
#define LWIP_ICMP			1
#define LWIP_RAW			1
#define LWIP_IPV4			1
#define LWIP_IPV6			1
#define LWIP_IPV6_AUTOCONFIG		1	/* SLAAC */
#define LWIP_IPV6_DHCP6			0
#define LWIP_IPV6_MLD			1
#define LWIP_TCP			1
#define LWIP_UDP			1
#define LWIP_DNS			1
#define LWIP_DHCP			1
#define LWIP_IGMP			1	/* mDNS later */
#define TCP_MSS				1460
#define TCP_WND				(8 * TCP_MSS)
#define TCP_SND_BUF			(8 * TCP_MSS)
#define TCP_SND_QUEUELEN		((4 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))
#define TCP_LISTEN_BACKLOG		1

/* lws' freertos pipe is a UDP socket pair on 127.0.0.1 */
#define LWIP_HAVE_LOOPIF		1
#define LWIP_NETIF_LOOPBACK		1
#define LWIP_LOOPBACK_MAX_PBUFS		8

#define LWIP_NETIF_STATUS_CALLBACK	1
#define LWIP_NETIF_LINK_CALLBACK	1
#define LWIP_NETIF_HOSTNAME		1
#define LWIP_NETIF_TX_SINGLE_PBUF	1
#define DHCP_DOES_ARP_CHECK		0
#define LWIP_DHCP_DOES_ACD_CHECK	0
#define LWIP_CHKSUM_ALGORITHM		3

#define TCPIP_THREAD_STACKSIZE		2048
#define TCPIP_THREAD_PRIO		(configMAX_PRIORITIES - 2)
#define DEFAULT_THREAD_STACKSIZE	1024
#define DEFAULT_RAW_RECVMBOX_SIZE	8
#define DEFAULT_UDP_RECVMBOX_SIZE	8
#define DEFAULT_TCP_RECVMBOX_SIZE	8
#define DEFAULT_ACCEPTMBOX_SIZE		8
#define TCPIP_MBOX_SIZE			16
#define LWIP_TCPIP_CORE_LOCKING_INPUT	1

#define LWIP_STATS			0
#define LWIP_DEBUG			0

#endif
