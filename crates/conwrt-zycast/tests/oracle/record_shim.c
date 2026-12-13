/* record_shim.c — LD_PRELOAD harness for byte-exact oracle testing.
 *
 * Interposes on the libc calls the zycast.c reference sender uses and
 * records every *datagram* (MSG_MORE-corked sends merged) into the same
 * record-file format as conwrt's RecordSink:
 *
 *   magic "ZYCASTR1", then repeated [u32 BE length][datagram bytes]
 *
 * Environment:
 *   ZYCAST_RECORD=path        record file to write (required)
 *   ZYCAST_MAX_RECORDS=n      cleanly _exit(0) after n datagrams
 *                             (stops the sender's infinite loop)
 *
 * connect() on the UDP socket is faked to success so no packets are ever
 * put on the wire and no multicast route is needed (sandbox/CI friendly).
 *
 * Part of the conwrt test suite; not used by any shipped binary.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const uint8_t MAGIC[8] = { 'Z', 'Y', 'C', 'A', 'S', 'T', 'R', '1' };

static int g_fd = -1;
static long g_max = -1;
static long g_count = 0;
static unsigned char g_buf[65536];
static size_t g_buf_len = 0;

static void record_init(void)
{
	if (g_fd >= 0)
		return;
	const char *path = getenv("ZYCAST_RECORD");
	if (!path) {
		write(2, "record_shim: ZYCAST_RECORD not set\n", 34);
		_exit(70);
	}
	g_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (g_fd < 0) {
		write(2, "record_shim: cannot open record file\n", 37);
		_exit(70);
	}
	if (write(g_fd, MAGIC, 8) != 8)
		_exit(70);
	const char *max = getenv("ZYCAST_MAX_RECORDS");
	if (max)
		g_max = atol(max);
}

static void record_flush(void)
{
	if (g_buf_len == 0)
		return;
	record_init();
	uint32_t len = (uint32_t)g_buf_len;
	uint8_t hdr[4] = { len >> 24, len >> 16, len >> 8, len };
	if (write(g_fd, hdr, 4) != 4)
		_exit(70);
	size_t off = 0;
	while (off < g_buf_len) {
		ssize_t w = write(g_fd, g_buf + off, g_buf_len - off);
		if (w <= 0)
			_exit(70);
		off += (size_t)w;
	}
	g_buf_len = 0;
	g_count++;
	if (g_max > 0 && g_count >= g_max)
		_exit(0); /* clean stop after the requested number of datagrams */
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
	(void)fd;
	if (len > sizeof(g_buf) - g_buf_len) {
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(g_buf + g_buf_len, buf, len);
	g_buf_len += len;
	if (!(flags & MSG_MORE))
		record_flush();
	/* pretend the kernel accepted and sent everything */
	return (ssize_t)len;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
	       const struct sockaddr *dest_addr, socklen_t addrlen)
{
	(void)dest_addr;
	(void)addrlen;
	(void)flags;
	return send(fd, buf, len, 0);
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	(void)fd;
	(void)addr;
	(void)addrlen;
	/* fake success; no network is needed or wanted in tests */
	return 0;
}
