/* platform_ax10.c - the real AX10 hardware backend of the platform HAL.
 *
 * Runs shell commands via system(), reads MAC from /sys, IPv4 via ioctl, and
 * speaks HTTP/UDP over raw sockets. This is the only file that actually touches
 * the device. */
#define _GNU_SOURCE
#include "unifi/platform.h"
#include "unifi/buf.h"
#include "unifi/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <net/if.h>

/* --- command / files ------------------------------------------------------- */

static int ax10_run(unifi_platform *p, const char *cmd)
{
	(void)p;
	unifi_info("  CMD %s", cmd);
	return system(cmd);
}

static int ax10_write_file(unifi_platform *p, const char *path,
                           const void *data, size_t n, int mode)
{
	(void)p;
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
	if (fd < 0) {
		unifi_warn("  write %s: %s", path, strerror(errno));
		return -1;
	}
	size_t off = 0;
	const unsigned char *b = data;
	while (off < n) {
		ssize_t w = write(fd, b + off, n - off);
		if (w <= 0) {
			close(fd);
			return -1;
		}
		off += (size_t)w;
	}
	close(fd);
	unifi_info("  WROTE %s (%zu bytes, mode %o)", path, n, (unsigned)mode);
	return 0;
}

static char *ax10_read_file(unifi_platform *p, const char *path, size_t *len)
{
	(void)p;
	FILE *f = fopen(path, "rb");
	if (!f)
		return NULL;
	unifi_buf b;
	unifi_buf_init(&b);
	unsigned char tmp[4096];
	size_t r;
	while ((r = fread(tmp, 1, sizeof tmp, f)) > 0)
		unifi_buf_append(&b, tmp, r);
	fclose(f);
	if (len)
		*len = b.len;
	return unifi_buf_steal(&b);
}

/* --- interface facts ------------------------------------------------------- */

static int ax10_get_mac(unifi_platform *p, const char *iface, uint8_t mac[6])
{
	(void)p;
	char path[128];
	snprintf(path, sizeof path, "/sys/class/net/%s/address", iface);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	char line[64];
	char *ok = fgets(line, sizeof line, f);
	fclose(f);
	if (!ok)
		return -1;
	unsigned v[6];
	if (sscanf(line, "%2x:%2x:%2x:%2x:%2x:%2x",
	           &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		mac[i] = (uint8_t)v[i];
	return 0;
}

static uint32_t ax10_get_ipv4(unifi_platform *p, const char *iface)
{
	(void)p;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 0;
	struct ifreq r;
	memset(&r, 0, sizeof r);
	snprintf(r.ifr_name, IFNAMSIZ, "%s", iface);
	uint32_t ip = 0;
	if (ioctl(fd, SIOCGIFADDR, &r) == 0)
		ip = ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr;
	close(fd);
	return ip;
}

/* --- HTTP ------------------------------------------------------------------ */

static int parse_url(const char *url, char *host, int *port, char *path)
{
	const char *p = url;
	if (strncmp(p, "http://", 7) == 0)
		p += 7;
	const char *slash = strchr(p, '/');
	size_t hplen = slash ? (size_t)(slash - p) : strlen(p);
	char hostport[256];
	if (hplen >= sizeof hostport)
		return -1;
	memcpy(hostport, p, hplen);
	hostport[hplen] = 0;
	char *colon = strchr(hostport, ':');
	*port = 80;
	if (colon) {
		*colon = 0;
		*port = atoi(colon + 1);
	}
	strcpy(host, hostport);
	strcpy(path, slash ? slash : "/");
	return 0;
}

static int ax10_http_post(unifi_platform *pl, const char *url,
                          const uint8_t *body, size_t blen,
                          int *status, uint8_t **resp, size_t *resplen)
{
	(void)pl;
	*status = -1;
	*resp = NULL;
	*resplen = 0;

	char host[256], path[512];
	int port;
	if (parse_url(url, host, &port, path) < 0)
		return -1;
	char portstr[8];
	snprintf(portstr, sizeof portstr, "%d", port);

	struct addrinfo hints, *ai = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, portstr, &hints, &ai) != 0 || !ai)
		return -1;
	int fd = socket(ai->ai_family, ai->ai_socktype, 0);
	if (fd < 0) {
		freeaddrinfo(ai);
		return -1;
	}
	if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
		close(fd);
		freeaddrinfo(ai);
		return -1;
	}
	freeaddrinfo(ai);

	char hdr[1024];
	int hl = snprintf(hdr, sizeof hdr,
		"POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/x-binary\r\n"
		"Content-Length: %zu\r\nConnection: close\r\n\r\n", path, host, port, blen);
	if (write(fd, hdr, (size_t)hl) != hl) {
		close(fd);
		return -1;
	}
	size_t off = 0;
	while (off < blen) {
		ssize_t w = write(fd, body + off, blen - off);
		if (w <= 0) {
			close(fd);
			return -1;
		}
		off += (size_t)w;
	}

	unifi_buf in;
	unifi_buf_init(&in);
	unsigned char tmp[4096];
	ssize_t r;
	while ((r = read(fd, tmp, sizeof tmp)) > 0)
		unifi_buf_append(&in, tmp, (size_t)r);
	close(fd);
	if (in.len == 0) {
		unifi_buf_free(&in);
		return -1;
	}

	if (in.len > 12 && memcmp(in.data, "HTTP/", 5) == 0) {
		const unsigned char *sp = memchr(in.data, ' ', in.len);
		if (sp)
			*status = atoi((const char *)sp + 1);
	}
	unsigned char *hdrend = NULL;
	for (size_t i = 0; i + 3 < in.len; i++)
		if (in.data[i] == '\r' && in.data[i + 1] == '\n' &&
		    in.data[i + 2] == '\r' && in.data[i + 3] == '\n') {
			hdrend = in.data + i + 4;
			break;
		}
	if (hdrend) {
		size_t bl = in.len - (size_t)(hdrend - in.data);
		unsigned char *rb = malloc(bl ? bl : 1);
		if (rb) {
			memcpy(rb, hdrend, bl);
			*resp = rb;
			*resplen = bl;
		}
	}
	unifi_buf_free(&in);
	return 0;
}

/* --- UDP ------------------------------------------------------------------- */

static int ax10_udp_send(unifi_platform *p, uint32_t src_ip, const char *dst_ip,
                         int port, const uint8_t *pkt, size_t n)
{
	(void)p;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	int on = 1;
	setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	if (src_ip) {
		struct sockaddr_in a;
		memset(&a, 0, sizeof a);
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = src_ip;
		a.sin_port = htons((uint16_t)port);
		if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
			a.sin_port = 0;
			bind(fd, (struct sockaddr *)&a, sizeof a);
		}
	}
	struct sockaddr_in d;
	memset(&d, 0, sizeof d);
	d.sin_family = AF_INET;
	d.sin_port = htons((uint16_t)port);
	d.sin_addr.s_addr = inet_addr(dst_ip);
	ssize_t w = sendto(fd, pkt, n, 0, (struct sockaddr *)&d, sizeof d);
	close(fd);
	return w < 0 ? -1 : 0;
}

static char *ax10_run_capture(unifi_platform *p, const char *cmd)
{
	(void)p;
	FILE *f = popen(cmd, "r");
	if (!f)
		return NULL;
	unifi_buf b;
	unifi_buf_init(&b);
	unsigned char tmp[4096];
	size_t r;
	while ((r = fread(tmp, 1, sizeof tmp, f)) > 0)
		unifi_buf_append(&b, tmp, r);
	pclose(f);
	return unifi_buf_steal(&b);
}

/* True device uptime from /proc/uptime (seconds since boot, first field).
 * Monotonic, so immune to the NTP clock step that happens shortly after boot. */
static uint32_t ax10_uptime(unifi_platform *p)
{
	(void)p;
	FILE *f = fopen("/proc/uptime", "r");
	if (!f)
		return 0;
	double up = 0;
	if (fscanf(f, "%lf", &up) != 1)
		up = 0;
	fclose(f);
	return up > 0 ? (uint32_t)up : 0;
}

static void ax10_destroy(unifi_platform *p)
{
	free(p);
}

unifi_platform *unifi_platform_ax10_new(void)
{
	unifi_platform *p = calloc(1, sizeof *p);
	if (!p)
		return NULL;
	p->ctx = NULL;
	p->run = ax10_run;
	p->write_file = ax10_write_file;
	p->read_file = ax10_read_file;
	p->get_mac = ax10_get_mac;
	p->get_ipv4 = ax10_get_ipv4;
	p->http_post = ax10_http_post;
	p->udp_send = ax10_udp_send;
	p->run_capture = ax10_run_capture;
	p->uptime = ax10_uptime;
	p->destroy = ax10_destroy;
	return p;
}
