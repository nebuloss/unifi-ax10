/*
 * ax10 - native (C) UniFi device agent for the TP-Link Archer AX10.
 *
 * A small, self-contained replacement for the Go ax10informd + ax10ctl, built
 * to fit the 128 KB `icons` persistence partition (links the device's own
 * libcrypto 1.0.2 + libz 1.2.7 + glibc 2.26 dynamically, so the binary is only
 * our code). It:
 *   - announces itself via UBNT L2 discovery (UDP 10001),
 *   - informs a UniFi controller (TNBU frame: 40-byte header + zlib + AES-128
 *     CBC/GCM), handling the adopt re-key and staying adopted with a stored key,
 *   - parses the pushed system_cfg and applies it: 802.1q uplink subifs, a
 *     bridge per VLAN, one hostapd per radio (primary VAP + bss= children), and
 *     `wl bss up` for the extra BSS (with retries - the timing bug that made the
 *     Go apply abort).
 *
 * Subcommands (for validation against the Go reference):
 *   ax10 selftest             - AES-CBC/GCM + zlib round-trip
 *   ax10 plan     <cfg>       - print the computed plan
 *   ax10 hostapd  <cfg> <wlN> - print the hostapd.conf for a radio
 * Default (no subcommand): run the inform agent (see -h).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <net/if.h>

/* ---- minimal OpenSSL 1.0.2 + zlib declarations (subset we use) ------------ */
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
extern unsigned char *MD5(const unsigned char *d, size_t n, unsigned char *md);
extern EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
extern void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *);
extern const EVP_CIPHER *EVP_aes_128_cbc(void);
extern const EVP_CIPHER *EVP_aes_128_gcm(void);
extern int EVP_EncryptInit_ex(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const unsigned char *, const unsigned char *);
extern int EVP_EncryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
extern int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *);
extern int EVP_DecryptInit_ex(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const unsigned char *, const unsigned char *);
extern int EVP_DecryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
extern int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *);
extern int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *, int, int, void *);
extern int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *, int);
extern int RAND_bytes(unsigned char *buf, int num);
#define EVP_CTRL_GCM_SET_IVLEN 0x9
#define EVP_CTRL_GCM_GET_TAG   0x10
#define EVP_CTRL_GCM_SET_TAG   0x11

extern int compress2(unsigned char *dest, unsigned long *destLen,
                     const unsigned char *source, unsigned long sourceLen, int level);
extern int uncompress(unsigned char *dest, unsigned long *destLen,
                      const unsigned char *source, unsigned long sourceLen);
extern unsigned long compressBound(unsigned long sourceLen);
#define Z_OK 0
#define Z_BUF_ERROR (-5)

/* ---- util ----------------------------------------------------------------- */
static void die(const char *f, ...) {
	va_list ap; va_start(ap, f);
	vfprintf(stderr, f, ap); va_end(ap);
	fputc('\n', stderr); exit(1);
}
static void logmsg(const char *f, ...) {
	char ts[32]; time_t now = time(NULL); struct tm tm;
	localtime_r(&now, &tm);
	strftime(ts, sizeof ts, "%Y/%m/%d %H:%M:%S", &tm);
	fputs(ts, stdout); fputc(' ', stdout);
	va_list ap; va_start(ap, f);
	vfprintf(stdout, f, ap); va_end(ap);
	fputc('\n', stdout); fflush(stdout);
}
static void *xmalloc(size_t n) { void *p = malloc(n); if (!p) die("oom"); return p; }

/* growable byte buffer */
typedef struct { unsigned char *b; size_t len, cap; } Buf;
static void buf_init(Buf *x) { x->b = NULL; x->len = x->cap = 0; }
static void buf_add(Buf *x, const void *p, size_t n) {
	if (x->len + n > x->cap) {
		x->cap = (x->len + n) * 2 + 64;
		x->b = realloc(x->b, x->cap);
		if (!x->b) die("oom");
	}
	memcpy(x->b + x->len, p, n); x->len += n;
}
static void buf_free(Buf *x) { free(x->b); x->b = NULL; x->len = x->cap = 0; }

static char *trimdup(const char *s, size_t n) {
	while (n && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) { s++; n--; }
	while (n && (s[n-1] == ' ' || s[n-1] == '\t' || s[n-1] == '\r' || s[n-1] == '\n')) n--;
	char *r = xmalloc(n + 1); memcpy(r, s, n); r[n] = 0; return r;
}

/* ---- crypto + zlib -------------------------------------------------------- */
static void default_key(unsigned char out[16]) { MD5((const unsigned char *)"ubnt", 4, out); }

static int hex2key(const char *hex, unsigned char out[16]) {
	int i; size_t n = strlen(hex);
	while (n && (hex[n-1]=='\n'||hex[n-1]=='\r'||hex[n-1]==' ')) n--;
	if (n != 32) return -1;
	for (i = 0; i < 16; i++) {
		unsigned v; if (sscanf(hex + 2*i, "%2x", &v) != 1) return -1; out[i] = (unsigned char)v;
	}
	return 0;
}

/* zlib-compress src -> out (malloc'd). returns len or -1. */
static long zcompress(const unsigned char *src, size_t slen, unsigned char **out) {
	unsigned long bound = compressBound((unsigned long)slen);
	unsigned char *dst = xmalloc(bound);
	unsigned long dlen = bound;
	if (compress2(dst, &dlen, src, (unsigned long)slen, 6) != Z_OK) { free(dst); return -1; }
	*out = dst; return (long)dlen;
}
/* zlib-decompress src -> out (malloc'd, grows until it fits). returns len or -1. */
static long zdecompress(const unsigned char *src, size_t slen, unsigned char **out) {
	unsigned long cap = slen * 8 + 4096;
	for (;;) {
		unsigned char *dst = xmalloc(cap);
		unsigned long dlen = cap;
		int rc = uncompress(dst, &dlen, src, (unsigned long)slen);
		if (rc == Z_OK) { *out = dst; return (long)dlen; }
		free(dst);
		if (rc == Z_BUF_ERROR && cap < 8u*1024*1024) { cap *= 2; continue; }
		return -1;
	}
}

/* ---- TNBU inform frame ---------------------------------------------------- */
#define INFORM_MAGIC 0x544E4255u
#define FLAG_ENCRYPTED 0x01
#define FLAG_ZLIB      0x02
#define FLAG_GCM       0x08

static void put32(unsigned char *p, uint32_t v) { p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static void put16(unsigned char *p, uint16_t v) { p[0]=v>>8; p[1]=v; }
static uint32_t get32(const unsigned char *p) { return ((uint32_t)p[0]<<24)|(p[1]<<16)|(p[2]<<8)|p[3]; }
static uint16_t get16(const unsigned char *p) { return (uint16_t)((p[0]<<8)|p[1]); }

static void inform_header(unsigned char h[40], const unsigned char mac[6],
                          uint16_t flags, const unsigned char iv[16], uint32_t plen) {
	memset(h, 0, 40);
	put32(h+0, INFORM_MAGIC);
	put32(h+4, 0);            /* version */
	memcpy(h+8, mac, 6);
	put16(h+14, flags);
	memcpy(h+16, iv, 16);
	put32(h+32, 1);           /* dataversion */
	put32(h+36, plen);
}

/* build a wire frame. returns malloc'd buffer + len via *outlen, or -1. */
static long inform_encode(const unsigned char mac[6], const unsigned char *payload,
                          size_t plen, const unsigned char key[16], int gcm,
                          unsigned char **out) {
	unsigned char *comp = NULL;
	long clen = zcompress(payload, plen, &comp);
	if (clen < 0) return -1;
	unsigned char iv[16];
	if (RAND_bytes(iv, 16) != 1) { free(comp); return -1; }

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	Buf f; buf_init(&f);
	int ol, fl;
	if (gcm) {
		unsigned char h[40];
		inform_header(h, mac, FLAG_ENCRYPTED|FLAG_ZLIB|FLAG_GCM, iv, (uint32_t)(clen + 16));
		unsigned char *ct = xmalloc(clen + 16);
		EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL);
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL);
		EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv);
		EVP_EncryptUpdate(ctx, NULL, &ol, h, 40);             /* AAD = header */
		EVP_EncryptUpdate(ctx, ct, &ol, comp, (int)clen);
		EVP_EncryptFinal_ex(ctx, ct + ol, &fl);
		unsigned char tag[16];
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
		buf_add(&f, h, 40); buf_add(&f, ct, ol + fl); buf_add(&f, tag, 16);
		free(ct);
	} else {
		unsigned char *ct = xmalloc(clen + 32);
		EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
		EVP_CIPHER_CTX_set_padding(ctx, 1);                    /* PKCS7 */
		EVP_EncryptUpdate(ctx, ct, &ol, comp, (int)clen);
		EVP_EncryptFinal_ex(ctx, ct + ol, &fl);
		unsigned char h[40];
		inform_header(h, mac, FLAG_ENCRYPTED|FLAG_ZLIB, iv, (uint32_t)(ol + fl));
		buf_add(&f, h, 40); buf_add(&f, ct, ol + fl);
		free(ct);
	}
	EVP_CIPHER_CTX_free(ctx);
	free(comp);
	*out = f.b; return (long)f.len;
}

/* decrypt+decompress. returns malloc'd plaintext + len via *outlen, or -1. */
static long inform_decode(const unsigned char *buf, size_t len,
                          const unsigned char key[16], unsigned char **out) {
	if (len < 40 || get32(buf) != INFORM_MAGIC) return -1;
	uint16_t flags = get16(buf+14);
	const unsigned char *iv = buf+16;
	uint32_t plen = get32(buf+36);
	const unsigned char *hdr = buf;
	const unsigned char *body = buf+40;
	if (plen > len-40) return -1;

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	unsigned char *comp = NULL; long complen = 0;
	int ol, fl, ok = 1;
	if (flags & FLAG_GCM) {
		if (plen < 16) { EVP_CIPHER_CTX_free(ctx); return -1; }
		int ctlen = (int)plen - 16;
		const unsigned char *tag = body + ctlen;
		comp = xmalloc(ctlen + 16);
		EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL);
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL);
		EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv);
		EVP_DecryptUpdate(ctx, NULL, &ol, hdr, 40);
		EVP_DecryptUpdate(ctx, comp, &ol, body, ctlen);
		EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag);
		if (EVP_DecryptFinal_ex(ctx, comp + ol, &fl) <= 0) ok = 0;
		complen = ol + fl;
	} else if (flags & FLAG_ENCRYPTED) {
		comp = xmalloc(plen + 16);
		EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
		EVP_CIPHER_CTX_set_padding(ctx, 1);
		EVP_DecryptUpdate(ctx, comp, &ol, body, (int)plen);
		if (EVP_DecryptFinal_ex(ctx, comp + ol, &fl) <= 0) ok = 0;
		complen = ol + fl;
	} else {
		comp = xmalloc(plen); memcpy(comp, body, plen); complen = plen;
	}
	EVP_CIPHER_CTX_free(ctx);
	if (!ok) { free(comp); return -1; }

	if (flags & FLAG_ZLIB) {
		long dl = zdecompress(comp, complen, out);
		free(comp);
		return dl;
	}
	*out = comp; return complen;
}

/* ---- HTTP POST ------------------------------------------------------------ */
/* parse http://host:port/path ; fills host/port/path. defaults port 80. */
static int parse_url(const char *url, char *host, int *port, char *path) {
	const char *p = url;
	if (strncmp(p, "http://", 7) == 0) p += 7;
	const char *slash = strchr(p, '/');
	const char *hp = p;
	size_t hplen = slash ? (size_t)(slash - p) : strlen(p);
	char hostport[256];
	if (hplen >= sizeof hostport) return -1;
	memcpy(hostport, hp, hplen); hostport[hplen] = 0;
	char *colon = strchr(hostport, ':');
	*port = 80;
	if (colon) { *colon = 0; *port = atoi(colon + 1); }
	strcpy(host, hostport);
	strcpy(path, slash ? slash : "/");
	return 0;
}

/* POST body to url. returns HTTP status (or -1); reply body via resp and resplen. */
static int http_post(const char *url, const unsigned char *body, size_t blen,
                     unsigned char **resp, size_t *resplen) {
	char host[256], path[512]; int port;
	if (parse_url(url, host, &port, path) < 0) return -1;
	char portstr[8]; snprintf(portstr, sizeof portstr, "%d", port);
	struct addrinfo hints, *ai = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, portstr, &hints, &ai) != 0 || !ai) return -1;
	int fd = socket(ai->ai_family, ai->ai_socktype, 0);
	if (fd < 0) { freeaddrinfo(ai); return -1; }
	if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) { close(fd); freeaddrinfo(ai); return -1; }
	freeaddrinfo(ai);

	char hdr[1024];
	int hl = snprintf(hdr, sizeof hdr,
		"POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/x-binary\r\n"
		"Content-Length: %zu\r\nConnection: close\r\n\r\n", path, host, port, blen);
	if (write(fd, hdr, hl) != hl) { close(fd); return -1; }
	size_t off = 0;
	while (off < blen) { ssize_t w = write(fd, body + off, blen - off); if (w <= 0) { close(fd); return -1; } off += w; }

	Buf in; buf_init(&in);
	unsigned char tmp[4096]; ssize_t r;
	while ((r = read(fd, tmp, sizeof tmp)) > 0) buf_add(&in, tmp, r);
	close(fd);
	if (in.len == 0) { buf_free(&in); return -1; }

	/* parse status line + find body */
	int status = -1;
	if (in.len > 12 && memcmp(in.b, "HTTP/", 5) == 0) {
		const unsigned char *sp = memchr(in.b, ' ', in.len);
		if (sp) status = atoi((const char *)sp + 1);
	}
	unsigned char *hdrend = NULL;
	for (size_t i = 0; i + 3 < in.len; i++)
		if (in.b[i]=='\r'&&in.b[i+1]=='\n'&&in.b[i+2]=='\r'&&in.b[i+3]=='\n') { hdrend = in.b + i + 4; break; }
	if (hdrend) {
		size_t bl = in.len - (hdrend - in.b);
		unsigned char *rb = xmalloc(bl ? bl : 1);
		memcpy(rb, hdrend, bl);
		*resp = rb; *resplen = bl;
	} else { *resp = NULL; *resplen = 0; }
	buf_free(&in);
	return status;
}

/* ---- UBNT discovery broadcast --------------------------------------------- */
static int disc_fd = -1;
static uint32_t disc_srcip = 0;
static void disc_open(uint32_t srcip) {
	disc_srcip = srcip;
	disc_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (disc_fd < 0) return;
	int on = 1; setsockopt(disc_fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
	struct sockaddr_in a; memset(&a, 0, sizeof a);
	a.sin_family = AF_INET; a.sin_addr.s_addr = srcip; a.sin_port = htons(10001);
	if (bind(disc_fd, (struct sockaddr *)&a, sizeof a) < 0) {
		a.sin_port = 0; bind(disc_fd, (struct sockaddr *)&a, sizeof a);
	}
}
static void tlv(Buf *b, unsigned char t, const unsigned char *v, int n) {
	unsigned char h[3] = { t, (unsigned char)(n>>8), (unsigned char)n };
	buf_add(b, h, 3); buf_add(b, v, n);
}
static void disc_send(const unsigned char mac[6], uint32_t ip, const char *host,
                      const char *model, const char *version, uint32_t uptime,
                      uint32_t seq, int adoptport) {
	if (disc_fd < 0) return;
	Buf body; buf_init(&body);
	unsigned char be[4], macip[10];
	tlv(&body, 0x01, mac, 6);
	memcpy(macip, mac, 6); memcpy(macip+6, &ip, 4);
	tlv(&body, 0x02, macip, 10);
	put32(be, uptime); tlv(&body, 0x0A, be, 4);
	if (host && *host) tlv(&body, 0x0B, (const unsigned char *)host, strlen(host));
	tlv(&body, 0x0C, (const unsigned char *)model, strlen(model));
	put32(be, seq); tlv(&body, 0x12, be, 4);
	tlv(&body, 0x13, mac, 6);
	tlv(&body, 0x15, (const unsigned char *)model, strlen(model));
	if (version && *version) tlv(&body, 0x16, (const unsigned char *)version, strlen(version));
	put32(be, 1); tlv(&body, 0x17, be, 4);
	unsigned char ap[2] = { (unsigned char)(adoptport>>8), (unsigned char)adoptport };
	tlv(&body, 0x1C, ap, 2);
	Buf pkt; buf_init(&pkt);
	unsigned char ph[4] = { 0x02, 0x06, (unsigned char)(body.len>>8), (unsigned char)body.len };
	buf_add(&pkt, ph, 4); buf_add(&pkt, body.b, body.len);
	struct sockaddr_in d; memset(&d, 0, sizeof d);
	d.sin_family = AF_INET; d.sin_port = htons(10001);
	d.sin_addr.s_addr = htonl(INADDR_BROADCAST);
	sendto(disc_fd, pkt.b, pkt.len, 0, (struct sockaddr *)&d, sizeof d);
	d.sin_addr.s_addr = inet_addr("233.89.188.1");
	sendto(disc_fd, pkt.b, pkt.len, 0, (struct sockaddr *)&d, sizeof d);
	buf_free(&body); buf_free(&pkt);
}

/* ---- JSON (build + minimal extract) --------------------------------------- */
/* extract the string value of top-level "key" from a JSON object, unescaped.
 * returns malloc'd string or NULL. */
static char *json_str(const char *json, const char *key) {
	char pat[128]; snprintf(pat, sizeof pat, "\"%s\"", key);
	const char *p = strstr(json, pat);
	if (!p) return NULL;
	p += strlen(pat);
	while (*p == ' ' || *p == '\t') p++;
	if (*p != ':') return NULL;
	p++;
	while (*p == ' ' || *p == '\t') p++;
	if (*p != '"') return NULL;
	p++;
	Buf out; buf_init(&out);
	while (*p && *p != '"') {
		char c = *p++;
		if (c == '\\' && *p) {
			char e = *p++;
			switch (e) {
			case 'n': c = '\n'; break; case 't': c = '\t'; break;
			case 'r': c = '\r'; break; case '"': c = '"'; break;
			case '\\': c = '\\'; break; case '/': c = '/'; break;
			case 'u': {
				unsigned v = 0; for (int i=0;i<4 && *p;i++){ char h=*p++; v<<=4;
					v |= (h>='0'&&h<='9')?h-'0':(h|32)-'a'+10; }
				c = (char)v; break; }
			default: c = e; break;
			}
		}
		buf_add(&out, &c, 1);
	}
	char z = 0; buf_add(&out, &z, 1);
	return (char *)out.b;
}

/* ---- cfg (key=value map) + plan ------------------------------------------- */
typedef struct { char *k, *v; } Pair;
typedef struct { Pair *p; int n; } Cfg;

static void cfg_parse(const char *text, Cfg *c) {
	c->p = NULL; c->n = 0; int cap = 0;
	const char *s = text;
	while (*s) {
		const char *nl = strchr(s, '\n');
		size_t ll = nl ? (size_t)(nl - s) : strlen(s);
		char *line = trimdup(s, ll);
		if (*line && line[0] != '#') {
			char *eq = strchr(line, '=');
			if (eq) {
				*eq = 0;
				char *k = trimdup(line, strlen(line));
				char *v = trimdup(eq + 1, strlen(eq + 1));
				if (c->n >= cap) { cap = cap*2 + 32; c->p = realloc(c->p, cap*sizeof(Pair)); if(!c->p) die("oom"); }
				c->p[c->n].k = k; c->p[c->n].v = v; c->n++;
			}
		}
		free(line);
		if (!nl) break;
		s = nl + 1;
	}
}
static const char *cfg_get(const Cfg *c, const char *k) {
	for (int i = 0; i < c->n; i++) if (strcmp(c->p[i].k, k) == 0) return c->p[i].v;
	return NULL;
}
static const char *cfg_getf(const Cfg *c, const char *fmt, ...) {
	char k[256]; va_list ap; va_start(ap, fmt); vsnprintf(k, sizeof k, fmt, ap); va_end(ap);
	return cfg_get(c, k);
}
/* sorted unique numeric sub-indices under "top." -> out[] (caller sizes), ret count. */
static int cfg_indices(const Cfg *c, const char *top, int *out, int max) {
	int n = 0; size_t tl = strlen(top);
	for (int i = 0; i < c->n; i++) {
		if (strncmp(c->p[i].k, top, tl) == 0 && c->p[i].k[tl] == '.') {
			const char *rest = c->p[i].k + tl + 1;
			char num[16]; int j = 0;
			while (rest[j] && rest[j] != '.' && j < 15) { num[j] = rest[j]; j++; }
			num[j] = 0;
			if (j == 0) continue;
			int ok = 1; for (int x = 0; x < j; x++) if (num[x] < '0' || num[x] > '9') { ok = 0; break; }
			if (!ok) continue;
			int val = atoi(num), dup = 0;
			for (int x = 0; x < n; x++) if (out[x] == val) { dup = 1; break; }
			if (!dup && n < max) out[n++] = val;
		}
	}
	for (int a = 0; a < n; a++) for (int b = a+1; b < n; b++) if (out[b] < out[a]) { int t = out[a]; out[a] = out[b]; out[b] = t; }
	return n;
}

typedef struct { char parent[32]; int vid; char name[40]; } Subif;
typedef struct {
	char devname[40], phy[24], band[4], radio[8], ifname[16], bridge[20];
	char ssid[64], security[20], psk[128], channel[8], country[8];
	int hidden, has_psk, vid;
} Vap;
typedef struct {
	Subif sub[16]; int nsub;
	int vids[16]; int nvid;
	Vap vap[16]; int nvap;
	char notes[1024];
} Plan;

static const char *band_of(const char *mode) {
	if (!mode) return "";
	char m[32]; int i=0; for (; mode[i] && i<31; i++) m[i] = (mode[i]>='A'&&mode[i]<='Z')?mode[i]+32:mode[i]; m[i]=0;
	if (strstr(m,"ng") || strncmp(m,"11b",3)==0 || strncmp(m,"11g",3)==0) return "2g";
	if (strstr(m,"na")||strstr(m,"ac")||strstr(m,"ax")||strstr(m,"he")||strstr(m,"eht")) return "5g";
	return "";
}
static const char *radio_of(const char *band) {
	if (strcmp(band,"2g")==0) return "wl1";
	if (strcmp(band,"5g")==0) return "wl0";
	return "";
}
static int vid_of_bridge(const char *name) {
	if (!name) return 0;
	const char *dot = strchr(name, '.');
	return dot ? atoi(dot + 1) : 0;
}
static const char *security_of(const Cfg *c, const char *a) {
	const char *wpa = cfg_getf(c, "%swpa", a);
	if (!wpa || !*wpa || strcmp(wpa,"0")==0) return "open";
	const char *mgmt = cfg_getf(c, "%swpa.key.1.mgmt", a);
	char m[32]=""; if (mgmt){ int i=0; for(;mgmt[i]&&i<31;i++) m[i]=(mgmt[i]>='a'&&mgmt[i]<='z')?mgmt[i]-32:mgmt[i]; m[i]=0; }
	if (strstr(m,"SAE") && strcmp(wpa,"3")==0) return "wpa3-sae";
	if (strstr(m,"SAE")) return "wpa2/wpa3-sae";
	if (strcmp(wpa,"2")==0) return "wpa2-psk";
	if (strcmp(wpa,"1")==0) return "wpa-psk";
	return "wpa?";
}

/* radio lookup by phy */
typedef struct { char phy[24], band[4], channel[8], country[8]; } Radio;

static void compute(const Cfg *c, Plan *pl) {
	memset(pl, 0, sizeof *pl);

	/* VLAN subifs */
	int idx[16]; int n = cfg_indices(c, "vlan", idx, 16);
	for (int i = 0; i < n && pl->nsub < 16; i++) {
		const char *dev = cfg_getf(c, "vlan.%d.devname", idx[i]);
		int vid = atoi(cfg_getf(c, "vlan.%d.id", idx[i]) ?: "0");
		if (!dev || !*dev || vid == 0) continue;
		Subif *s = &pl->sub[pl->nsub++];
		snprintf(s->parent, sizeof s->parent, "%s", dev);
		s->vid = vid;
		snprintf(s->name, sizeof s->name, "%s.%d", dev, vid);
	}

	/* bridges -> collect VIDs + port->vid map (built on the fly below) */
	int bidx[16]; int nb = cfg_indices(c, "bridge", bidx, 16);

	/* radios */
	Radio radios[8]; int nr = 0;
	/* vap devname -> phy */
	struct { char dev[40], phy[24]; } v2p[32]; int nv2p = 0;
	int ridx[16]; int nri = cfg_indices(c, "radio", ridx, 16);
	for (int i = 0; i < nri; i++) {
		const char *phy = cfg_getf(c, "radio.%d.phyname", ridx[i]);
		if (!phy || !*phy) continue;
		const char *cc = cfg_getf(c, "radio.%d.countrycode", ridx[i]);
		if (!cc || !*cc) cc = cfg_get(c, "radio.countrycode");
		if (nr < 8) {
			Radio *r = &radios[nr++];
			snprintf(r->phy, sizeof r->phy, "%s", phy);
			snprintf(r->band, sizeof r->band, "%s", band_of(cfg_getf(c, "radio.%d.ieee_mode", ridx[i])));
			const char *ch = cfg_getf(c, "radio.%d.channel", ridx[i]);
			snprintf(r->channel, sizeof r->channel, "%s", ch ?: "");
			snprintf(r->country, sizeof r->country, "%s", cc ?: "");
		}
		const char *d = cfg_getf(c, "radio.%d.devname", ridx[i]);
		if (d && *d && nv2p < 32) { snprintf(v2p[nv2p].dev,40,"%s",d); snprintf(v2p[nv2p].phy,24,"%s",phy); nv2p++; }
		int vn[16]; int nvn = cfg_indices(c, (char[64]){0}, vn, 0); (void)nvn; /* placeholder */
		char vpfx[48]; snprintf(vpfx, sizeof vpfx, "radio.%d.virtual", ridx[i]);
		int vv[16]; int nvv = cfg_indices(c, vpfx, vv, 16);
		for (int k = 0; k < nvv; k++) {
			const char *vd = cfg_getf(c, "radio.%d.virtual.%d.devname", ridx[i], vv[k]);
			if (vd && *vd && nv2p < 32) { snprintf(v2p[nv2p].dev,40,"%s",vd); snprintf(v2p[nv2p].phy,24,"%s",phy); nv2p++; }
		}
	}

	/* port -> vid from bridges */
	struct { char dev[40]; int vid; } pv[48]; int npv = 0;
	for (int i = 0; i < nb; i++) {
		const char *name = cfg_getf(c, "bridge.%d.devname", bidx[i]);
		if (!name || !*name) continue;
		int vid = vid_of_bridge(name);
		char ppfx[48]; snprintf(ppfx, sizeof ppfx, "bridge.%d.port", bidx[i]);
		int pidx[32]; int np = cfg_indices(c, ppfx, pidx, 32);
		for (int k = 0; k < np; k++) {
			const char *d = cfg_getf(c, "bridge.%d.port.%d.devname", bidx[i], pidx[k]);
			if (d && *d && npv < 48) { snprintf(pv[npv].dev,40,"%s",d); pv[npv].vid = vid; npv++; }
		}
	}

	/* aaa VAPs */
	int aidx[16]; int na = cfg_indices(c, "aaa", aidx, 16);
	for (int i = 0; i < na && pl->nvap < 16; i++) {
		char a[16]; snprintf(a, sizeof a, "aaa.%d.", aidx[i]);
		const char *dev = cfg_getf(c, "%sdevname", a);
		const char *ssid = cfg_getf(c, "%sssid", a);
		if (!dev || !*dev || !ssid || !*ssid) continue;
		const char *phy = NULL;
		for (int x = 0; x < nv2p; x++) if (strcmp(v2p[x].dev, dev) == 0) { phy = v2p[x].phy; break; }
		char phybuf[24];
		if (!phy) { const char *ap = strstr(dev, "ap"); if (ap && ap > dev) { size_t l = ap - dev; if (l>23) l=23; memcpy(phybuf,dev,l); phybuf[l]=0; phy = phybuf; } else phy = dev; }
		const char *bnd = ""; Radio *rr = NULL;
		for (int x = 0; x < nr; x++) if (strcmp(radios[x].phy, phy) == 0) { bnd = radios[x].band; rr = &radios[x]; break; }
		int vid = 0; for (int x = 0; x < npv; x++) if (strcmp(pv[x].dev, dev) == 0) { vid = pv[x].vid; break; }
		int bv = vid_of_bridge(cfg_getf(c, "%sbr.devname", a));
		if (bv > 0) vid = bv;
		Vap *ap = &pl->vap[pl->nvap++];
		snprintf(ap->devname, sizeof ap->devname, "%s", dev);
		snprintf(ap->phy, sizeof ap->phy, "%s", phy);
		snprintf(ap->band, sizeof ap->band, "%s", bnd);
		snprintf(ap->radio, sizeof ap->radio, "%s", radio_of(bnd));
		snprintf(ap->ssid, sizeof ap->ssid, "%s", ssid);
		snprintf(ap->security, sizeof ap->security, "%s", security_of(c, a));
		ap->vid = vid;
		ap->hidden = (cfg_getf(c, "%shide_ssid", a) && strcmp(cfg_getf(c, "%shide_ssid", a),"true")==0);
		const char *k = cfg_getf(c, "%swpa.psk", a);
		if (k && *k) { ap->has_psk = 1; snprintf(ap->psk, sizeof ap->psk, "%s", k); }
		if (rr) { snprintf(ap->channel, sizeof ap->channel, "%s", rr->channel); snprintf(ap->country, sizeof ap->country, "%s", rr->country); }
	}

	/* sort VAPs by devname (stable-ish insertion) */
	for (int a = 0; a < pl->nvap; a++) for (int b = a+1; b < pl->nvap; b++)
		if (strcmp(pl->vap[b].devname, pl->vap[a].devname) < 0) { Vap t = pl->vap[a]; pl->vap[a] = pl->vap[b]; pl->vap[b] = t; }

	/* allocate wlN.{1,3} per radio + bridge brv<vid> (apply uses our VLAN bridge) */
	int slots[2] = {1, 3};
	struct { char radio[8]; int used; } sl[4]; int nsl = 0;
	for (int i = 0; i < pl->nvap; i++) {
		Vap *ap = &pl->vap[i];
		if (!*ap->radio) continue;
		int si = -1; for (int x = 0; x < nsl; x++) if (strcmp(sl[x].radio, ap->radio)==0) { si = x; break; }
		if (si < 0) { si = nsl; snprintf(sl[nsl].radio,8,"%s",ap->radio); sl[nsl].used = 0; nsl++; }
		int nth = sl[si].used++;
		if (nth >= 2) { strncat(pl->notes, "radio over 2 VAPs; extra needs new brcm BSS\n", sizeof pl->notes-strlen(pl->notes)-1); continue; }
		snprintf(ap->ifname, sizeof ap->ifname, "%s.%d", ap->radio, slots[nth]);
		if (ap->vid > 0) snprintf(ap->bridge, sizeof ap->bridge, "brv%d", ap->vid);
		else snprintf(ap->bridge, sizeof ap->bridge, "br-lan");
	}

	/* unique vids from subifs */
	for (int i = 0; i < pl->nsub; i++) {
		int dup = 0; for (int x = 0; x < pl->nvid; x++) if (pl->vids[x] == pl->sub[i].vid) dup = 1;
		if (!dup && pl->nvid < 16) pl->vids[pl->nvid++] = pl->sub[i].vid;
	}
}

/* ---- hostapd.conf --------------------------------------------------------- */
static const char *iso3166(const char *num) {
	static const struct { const char *n, *a; } m[] = {
		{"840","US"},{"276","DE"},{"250","FR"},{"826","GB"},{"724","ES"},{"380","IT"},
		{"528","NL"},{"056","BE"},{"372","IE"},{"620","PT"},{"756","CH"},{"040","AT"},
		{"208","DK"},{"752","SE"},{"578","NO"},{"124","CA"},{"392","JP"},{"036","AU"},{"554","NZ"},{NULL,NULL}};
	if (!num) return "";
	for (int i = 0; m[i].n; i++) if (strcmp(m[i].n, num) == 0) return m[i].a;
	return "";
}
static void vap_block(Buf *b, const Vap *ap) {
	char line[256];
	#define W(...) do { int _l = snprintf(line, sizeof line, __VA_ARGS__); buf_add(b, line, _l); buf_add(b, "\n", 1); } while (0)
	W("bridge=%s", ap->bridge);
	W("ctrl_interface=/var/run/hostapd");
	W("ssid=%s", ap->ssid);
	W("wmm_enabled=1");
	W("auth_algs=1");
	if (ap->hidden) W("ignore_broadcast_ssid=1");
	if (strcmp(ap->security, "open") == 0) {
		/* no wpa */
	} else if (strstr(ap->security, "sae")) {
		W("wpa=2"); W("wpa_key_mgmt=SAE"); W("rsn_pairwise=CCMP"); W("ieee80211w=2");
		W("sae_password=%s", ap->psk);
	} else {
		W("wpa=2"); W("wpa_key_mgmt=WPA-PSK"); W("wpa_pairwise=CCMP"); W("rsn_pairwise=CCMP");
		W("wpa_passphrase=%s", ap->psk);
	}
	#undef W
}
/* render the hostapd.conf for the radio of the given set of VAPs (primary first). */
static char *hostapd_conf(const Plan *pl, const char *radio) {
	/* gather VAPs on this radio with an ifname+vid>0, sorted by ifname */
	const Vap *aps[8]; int n = 0;
	for (int i = 0; i < pl->nvap; i++)
		if (strcmp(pl->vap[i].radio, radio) == 0 && pl->vap[i].ifname[0] && pl->vap[i].vid > 0 && n < 8)
			aps[n++] = &pl->vap[i];
	for (int a = 0; a < n; a++) for (int b = a+1; b < n; b++)
		if (strcmp(aps[b]->ifname, aps[a]->ifname) < 0) { const Vap *t = aps[a]; aps[a] = aps[b]; aps[b] = t; }
	if (n == 0) return NULL;
	Buf b; buf_init(&b);
	char line[256];
	#define W(...) do { int _l = snprintf(line, sizeof line, __VA_ARGS__); buf_add(&b, line, _l); buf_add(&b, "\n", 1); } while (0)
	W("driver=nl80211");
	W("interface=%s", aps[0]->ifname);
	W("hw_mode=%s", strcmp(aps[0]->band,"2g")==0 ? "g" : "a");
	const char *ch = aps[0]->channel;
	int chnum = ch && *ch; for (const char *q = ch; q && *q; q++) if (*q < '0' || *q > '9') { chnum = 0; break; }
	char chbuf[8];
	if (!chnum) { snprintf(chbuf, sizeof chbuf, "%s", strcmp(aps[0]->band,"2g")==0 ? "1" : "36"); W("# controller channel=auto; defaulted (brcm ACS to verify)"); }
	else snprintf(chbuf, sizeof chbuf, "%s", ch);
	W("channel=%s", chbuf);
	const char *cc = iso3166(aps[0]->country);
	if (*cc) { W("country_code=%s", cc); W("ieee80211d=1"); if (strcmp(aps[0]->band,"5g")==0) W("ieee80211h=1"); }
	vap_block(&b, aps[0]);
	for (int i = 1; i < n; i++) { buf_add(&b, "\n", 1); snprintf(line, sizeof line, "bss=%s\n", aps[i]->ifname); buf_add(&b, line, strlen(line)); vap_block(&b, aps[i]); }
	char z = 0; buf_add(&b, &z, 1);
	#undef W
	return (char *)b.b;
}

/* list the managed radios (wl0/wl1 with >=1 managed VAP), sorted. */
static int managed_radios(const Plan *pl, char out[4][8]) {
	int n = 0;
	for (int i = 0; i < pl->nvap; i++) {
		const Vap *ap = &pl->vap[i];
		if (!ap->ifname[0] || ap->vid <= 0 || !*ap->radio) continue;
		int dup = 0; for (int x = 0; x < n; x++) if (strcmp(out[x], ap->radio)==0) dup = 1;
		if (!dup && n < 4) { snprintf(out[n], 8, "%s", ap->radio); n++; }
	}
	for (int a = 0; a < n; a++) for (int b = a+1; b < n; b++) if (strcmp(out[b], out[a]) < 0) { char t[8]; strcpy(t,out[a]); strcpy(out[a],out[b]); strcpy(out[b],t); }
	return n;
}

/* ---- apply / revert ------------------------------------------------------- */
static int runcmd(const char *fmt, ...) {
	char cmd[1024]; va_list ap; va_start(ap, fmt); vsnprintf(cmd, sizeof cmd, fmt, ap); va_end(ap);
	logmsg("  CMD %s", cmd);
	return system(cmd);
}
static void write_conf(const char *path, const char *content) {
	int fd = open(path, O_WRONLY|O_CREAT|O_TRUNC, 0600);
	if (fd < 0) { logmsg("  write %s: %s", path, strerror(errno)); return; }
	size_t len = strlen(content), off = 0;
	while (off < len) { ssize_t w = write(fd, content + off, len - off); if (w <= 0) break; off += w; }
	close(fd);
	logmsg("  WROTE %s (%zu bytes, mode 600)", path, len);
}
static const char *vendor_conf(const char *radio) { static char p[64]; snprintf(p, sizeof p, "/tmp/%s.1_hapd.conf", radio); return p; }
static const char *radio_conf(const char *radio) { static char p[64]; snprintf(p, sizeof p, "/tmp/%s_ax10.conf", radio); return p; }

static void apply_plan(const Plan *pl) {
	/* 1. VLAN subifs */
	for (int i = 0; i < pl->nsub; i++) {
		runcmd("ip link add link %s name %s type vlan id %d 2>/dev/null; true", pl->sub[i].parent, pl->sub[i].name, pl->sub[i].vid);
		runcmd("ip link set %s up", pl->sub[i].name);
	}
	/* 2. bridge per VLAN */
	for (int i = 0; i < pl->nvid; i++) {
		int vid = pl->vids[i];
		const char *sub = NULL; for (int x = 0; x < pl->nsub; x++) if (pl->sub[x].vid == vid) { sub = pl->sub[x].name; break; }
		runcmd("brctl addbr brv%d 2>/dev/null; true", vid);
		if (sub) runcmd("brctl addif brv%d %s 2>/dev/null; true", vid, sub);
		runcmd("ifconfig brv%d up", vid);
	}
	/* 3. one hostapd per radio */
	char radios[4][8]; int nr = managed_radios(pl, radios);
	for (int r = 0; r < nr; r++) {
		char *conf = hostapd_conf(pl, radios[r]);
		if (!conf) continue;
		runcmd("kill $(ps w | grep '[h]ostapd -B %s' | awk '{print $1}') 2>/dev/null; true", vendor_conf(radios[r]));
		write_conf(radio_conf(radios[r]), conf);
		free(conf);
		runcmd("hostapd -B %s", radio_conf(radios[r]));
		/* extra bss= children (wlN.3) default down on brcm; nudge up with retries
		 * (the timing bug: 'wl bss up' fails right after hostapd launch). */
		const Vap *aps[8]; int n = 0;
		for (int i = 0; i < pl->nvap; i++) if (strcmp(pl->vap[i].radio, radios[r])==0 && pl->vap[i].ifname[0] && pl->vap[i].vid>0 && n<8) aps[n++] = &pl->vap[i];
		for (int a = 0; a < n; a++) for (int b = a+1; b < n; b++) if (strcmp(aps[b]->ifname, aps[a]->ifname) < 0) { const Vap *t=aps[a]; aps[a]=aps[b]; aps[b]=t; }
		for (int i = 1; i < n; i++)
			runcmd("for t in 1 2 3 4 5 6; do wl -i %s bss up 2>/dev/null && break; sleep 1; done; true", aps[i]->ifname);
	}
}
static void revert_plan(const Plan *pl) {
	char radios[4][8]; int nr = managed_radios(pl, radios);
	for (int r = 0; r < nr; r++) {
		runcmd("kill $(ps w | grep '[h]ostapd -B %s' | awk '{print $1}') 2>/dev/null; true", radio_conf(radios[r]));
		runcmd("hostapd -B %s 2>/dev/null; true", vendor_conf(radios[r]));
		const Vap *aps[8]; int n = 0;
		for (int i = 0; i < pl->nvap; i++) if (strcmp(pl->vap[i].radio, radios[r])==0 && pl->vap[i].ifname[0] && pl->vap[i].vid>0 && n<8) aps[n++] = &pl->vap[i];
		for (int a = 0; a < n; a++) for (int b = a+1; b < n; b++) if (strcmp(aps[b]->ifname, aps[a]->ifname) < 0) { const Vap *t=aps[a]; aps[a]=aps[b]; aps[b]=t; }
		for (int i = 1; i < n; i++) runcmd("wl -i %s bss down 2>/dev/null; true", aps[i]->ifname);
	}
	for (int i = 0; i < pl->nvid; i++) { runcmd("ifconfig brv%d down 2>/dev/null; true", pl->vids[i]); runcmd("brctl delbr brv%d 2>/dev/null; true", pl->vids[i]); }
	for (int i = 0; i < pl->nsub; i++) runcmd("ip link del %s 2>/dev/null; true", pl->sub[i].name);
}

/* ---- device identity ------------------------------------------------------ */
static int read_mac(const char *iface, unsigned char out[6], char str[18]) {
	char path[128]; snprintf(path, sizeof path, "/sys/class/net/%s/address", iface);
	FILE *f = fopen(path, "r"); if (!f) return -1;
	char line[64]; if (!fgets(line, sizeof line, f)) { fclose(f); return -1; } fclose(f);
	unsigned v[6]; if (sscanf(line, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6) return -1;
	for (int i = 0; i < 6; i++) out[i] = (unsigned char)v[i];
	snprintf(str, 18, "%02x:%02x:%02x:%02x:%02x:%02x", v[0],v[1],v[2],v[3],v[4],v[5]);
	return 0;
}
static uint32_t iface_ipv4(const char *iface) {
	int fd = socket(AF_INET, SOCK_DGRAM, 0); if (fd < 0) return 0;
	struct ifreq r; memset(&r, 0, sizeof r); snprintf(r.ifr_name, IFNAMSIZ, "%s", iface);
	uint32_t ip = 0;
	if (ioctl(fd, SIOCGIFADDR, &r) == 0) ip = ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr;
	close(fd); return ip;
}
static void serial_of(const char *mac, char out[16]) {
	int j = 0; for (int i = 0; mac[i] && j < 15; i++) if (mac[i] != ':') out[j++] = (mac[i]>='a'&&mac[i]<='z')?mac[i]-32:mac[i];
	out[j] = 0;
}

/* ---- inform payload ------------------------------------------------------- */
static char *build_payload(const char *mac, uint32_t ip, const char *host, const char *model,
                           const char *version, const char *url, uint32_t uptime,
                           const char *cfgversion, int adopted) {
	char serial[16]; serial_of(mac, serial);
	char ipstr[16]; struct in_addr ia; ia.s_addr = ip; snprintf(ipstr, sizeof ipstr, "%s", inet_ntoa(ia));
	int def = adopted ? 0 : 1;
	int state = adopted ? 2 : 1;
	Buf b; buf_init(&b);
	char tmp[1024];
	int l = snprintf(tmp, sizeof tmp,
		"{\"mac\":\"%s\",\"serial\":\"%s\",\"model\":\"%s\",\"model_display\":\"%s\","
		"\"display_name\":\"%s\",\"type\":\"uap\",\"version\":\"%s\",\"board_rev\":0,"
		"\"ip\":\"%s\",\"hostname\":\"%s\",\"inform_url\":\"%s\",\"uptime\":%u,\"time\":%ld,"
		"\"cfgversion\":\"%s\",\"fw_caps\":3,\"state\":%d,\"default\":%s,\"_default_key\":%s,"
		"\"uplink\":\"eth0\",\"has_eth1\":false,",
		mac, serial, model, model, model, version, ipstr, host, url, uptime, (long)time(NULL),
		cfgversion, state, def?"true":"false", def?"true":"false");
	buf_add(&b, tmp, l);
	l = snprintf(tmp, sizeof tmp,
		"\"if_table\":[{\"name\":\"eth0\",\"mac\":\"%s\",\"ip\":\"%s\",\"up\":true}],", mac, ipstr);
	buf_add(&b, tmp, l);
	const char *radios =
		"\"radio_table\":[{\"name\":\"wifi0\",\"radio\":\"ng\",\"channel\":\"auto\",\"ht\":\"20\","
		"\"min_txpower\":5,\"max_txpower\":22,\"nss\":2,\"tx_power\":\"auto\",\"tx_power_mode\":\"auto\","
		"\"antenna_gain\":3,\"builtin_antenna\":true,\"builtin_ant_gain\":3},"
		"{\"name\":\"wifi1\",\"radio\":\"na\",\"channel\":\"auto\",\"ht\":\"80\",\"min_txpower\":5,"
		"\"max_txpower\":23,\"nss\":2,\"tx_power\":\"auto\",\"tx_power_mode\":\"auto\",\"antenna_gain\":3,"
		"\"builtin_antenna\":true,\"builtin_ant_gain\":3}],";
	buf_add(&b, radios, strlen(radios));
	const char *tail = "\"vap_table\":[],\"selfrun_beacon\":true,\"isolated\":false,\"locating\":false}";
	buf_add(&b, tail, strlen(tail));
	char z = 0; buf_add(&b, &z, 1);
	return (char *)b.b;
}

/* ---- globals for reply handling ------------------------------------------- */
static char g_cfgversion[64] = "0";
static char *g_applied_cfg = NULL;   /* last system_cfg we applied */
static int  g_do_apply = 0;
static const char *g_save_authkey = NULL;
static const char *g_dump = NULL;

static void save_file(const char *path, const char *data, size_t len) {
	int fd = open(path, O_WRONLY|O_CREAT|O_TRUNC, 0600); if (fd < 0) return;
	size_t off = 0; while (off < len) { ssize_t w = write(fd, data + off, len - off); if (w <= 0) break; off += w; } close(fd);
}

/* handle a decoded 200 reply. updates key/gcm/adopted in place. */
static void handle_reply(const char *json, unsigned char key[16], int *gcm, int *adopted) {
	char *typ = json_str(json, "_type");
	logmsg("  reply _type=%s", typ ? typ : "?");
	char *topcv = json_str(json, "cfgversion");
	if (topcv && *topcv) { snprintf(g_cfgversion, sizeof g_cfgversion, "%s", topcv); }
	free(topcv);

	char *mgmt = json_str(json, "mgmt_cfg");
	if (mgmt) {
		Cfg mc; cfg_parse(mgmt, &mc);
		const char *cv = cfg_get(&mc, "cfgversion");
		if (cv && *cv && strcmp(cv, g_cfgversion) != 0) { snprintf(g_cfgversion, sizeof g_cfgversion, "%s", cv); logmsg("  cfgversion -> %s", cv); }
		const char *ak = cfg_get(&mc, "authkey");
		if (ak && *ak) {
			unsigned char nk[16];
			if (hex2key(ak, nk) == 0 && memcmp(nk, key, 16) != 0) { memcpy(key, nk, 16); *adopted = 1; logmsg("  ADOPTED: switched to controller authkey"); }
			if (g_save_authkey) { char line[64]; int n = snprintf(line, sizeof line, "%s\n", ak); save_file(g_save_authkey, line, n); }
		}
		const char *gc = cfg_get(&mc, "use_aes_gcm");
		if (gc && strcmp(gc, "true") == 0 && !*gcm) { *gcm = 1; logmsg("  switched to AES-GCM"); }
		/* free mc */
		for (int i = 0; i < mc.n; i++) { free(mc.p[i].k); free(mc.p[i].v); } free(mc.p);
		free(mgmt);
	}

	char *sys = json_str(json, "system_cfg");
	if (sys && *sys) {
		Plan pl; Cfg sc; cfg_parse(sys, &sc); compute(&sc, &pl);
		logmsg("  pushed system_cfg -> %d subif, %d vid, %d VAP", pl.nsub, pl.nvid, pl.nvap);
		for (int i = 0; i < pl.nvap; i++)
			logmsg("    VAP %s ssid=%s %s -> %s bridge=%s", pl.vap[i].devname, pl.vap[i].ssid, pl.vap[i].band, pl.vap[i].ifname, pl.vap[i].bridge);
		for (int i = 0; i < sc.n; i++) { free(sc.p[i].k); free(sc.p[i].v); } free(sc.p);
		if (g_dump) save_file(g_dump, sys, strlen(sys));
		if (g_do_apply && (!g_applied_cfg || strcmp(sys, g_applied_cfg) != 0)) {
			if (g_applied_cfg) { Plan op; Cfg oc; cfg_parse(g_applied_cfg, &oc); compute(&oc, &op); revert_plan(&op); for (int i=0;i<oc.n;i++){free(oc.p[i].k);free(oc.p[i].v);} free(oc.p); }
			apply_plan(&pl);
			free(g_applied_cfg); g_applied_cfg = strdup(sys);
			logmsg("  APPLIED config (%d VAPs)", pl.nvap);
		}
	}
	free(sys);
	free(typ);
}

/* ---- selftest / plan / hostapd subcommands -------------------------------- */
static char *read_whole(const char *path) {
	FILE *f = fopen(path, "r"); if (!f) die("open %s: %s", path, strerror(errno));
	Buf b; buf_init(&b); char t[4096]; size_t r;
	while ((r = fread(t, 1, sizeof t, f)) > 0) buf_add(&b, t, r);
	fclose(f); char z = 0; buf_add(&b, &z, 1); return (char *)b.b;
}
static int cmd_selftest(void) {
	unsigned char key[16]; default_key(key);
	unsigned char mac[6] = {0x9c,0x53,0x22,0x00,0x00,0x01};
	const char *msg = "{\"_type\":\"selftest\",\"hello\":\"ax10\"}";
	for (int gcm = 0; gcm <= 1; gcm++) {
		unsigned char *frame; long fl = inform_encode(mac, (const unsigned char *)msg, strlen(msg), key, gcm, &frame);
		if (fl < 0) die("encode %s failed", gcm?"gcm":"cbc");
		unsigned char *pt; long pl = inform_decode(frame, fl, key, &pt);
		if (pl < 0) die("decode %s failed", gcm?"gcm":"cbc");
		if ((size_t)pl != strlen(msg) || memcmp(pt, msg, pl) != 0) die("roundtrip %s mismatch", gcm?"gcm":"cbc");
		printf("selftest %s: OK (frame %ld bytes)\n", gcm?"gcm":"cbc", fl);
		free(frame); free(pt);
	}
	return 0;
}
static int cmd_plan(const char *path) {
	char *txt = read_whole(path); Cfg c; cfg_parse(txt, &c); Plan pl; compute(&c, &pl);
	printf("VLAN subifs:\n"); for (int i=0;i<pl.nsub;i++) printf("  %s (vid %d on %s)\n", pl.sub[i].name, pl.sub[i].vid, pl.sub[i].parent);
	printf("VIDs:"); for (int i=0;i<pl.nvid;i++) printf(" %d", pl.vids[i]); printf("\n");
	printf("VAPs:\n"); for (int i=0;i<pl.nvap;i++) printf("  %-8s ssid=%-16s %s -> %-7s (%s) %-10s psk=%s bridge=%s\n",
		pl.vap[i].devname, pl.vap[i].ssid, pl.vap[i].band, pl.vap[i].ifname, pl.vap[i].radio, pl.vap[i].security, pl.vap[i].has_psk?"(set)":"-", pl.vap[i].bridge);
	return 0;
}
static int cmd_hostapd(const char *path, const char *radio) {
	char *txt = read_whole(path); Cfg c; cfg_parse(txt, &c); Plan pl; compute(&c, &pl);
	char *conf = hostapd_conf(&pl, radio);
	if (!conf) die("no managed VAPs on %s", radio);
	fputs(conf, stdout);
	return 0;
}

/* ---- main ----------------------------------------------------------------- */
static const char *argval(int argc, char **argv, int *i) {
	if (*i + 1 >= argc) die("missing value for %s", argv[*i]);
	return argv[++(*i)];
}
int main(int argc, char **argv) {
	setenv("PATH", "/sbin:/usr/sbin:/usr/bin:/bin", 1);

	if (argc > 1 && strcmp(argv[1], "selftest") == 0) return cmd_selftest();
	if (argc > 1 && strcmp(argv[1], "plan") == 0) { if (argc < 3) die("usage: ax10 plan <cfg>"); return cmd_plan(argv[2]); }
	if (argc > 1 && strcmp(argv[1], "hostapd") == 0) { if (argc < 4) die("usage: ax10 hostapd <cfg> <wlN>"); return cmd_hostapd(argv[2], argv[3]); }

	/* inform agent */
	const char *url = "http://127.0.0.1:8080/inform";
	const char *keyhex = NULL, *keyfile = NULL, *mac_iface = "eth0";
	const char *model = "U7LT", *version = "6.8.2.15592", *host = "ax10";
	const char *applied_file = NULL, *ipopt = NULL, *bootstrap_file = NULL;
	int every = 10, broadcast = 0, daemon_mode = 0, iterations = 0, adopt_port = 22;

	for (int i = 1; i < argc; i++) {
		char *a = argv[i];
		if (strcmp(a, "-url") == 0) url = argval(argc, argv, &i);
		else if (strcmp(a, "-key") == 0) keyhex = argval(argc, argv, &i);
		else if (strcmp(a, "-key-file") == 0) keyfile = argval(argc, argv, &i);
		else if (strcmp(a, "-mac-iface") == 0) mac_iface = argval(argc, argv, &i);
		else if (strcmp(a, "-ip") == 0) ipopt = argval(argc, argv, &i);
		else if (strcmp(a, "-model") == 0) model = argval(argc, argv, &i);
		else if (strcmp(a, "-version") == 0) version = argval(argc, argv, &i);
		else if (strcmp(a, "-hostname") == 0) host = argval(argc, argv, &i);
		else if (strcmp(a, "-every") == 0) every = atoi(argval(argc, argv, &i));
		else if (strcmp(a, "-dump") == 0) g_dump = argval(argc, argv, &i);
		else if (strcmp(a, "-save-authkey") == 0) g_save_authkey = argval(argc, argv, &i);
		else if (strcmp(a, "-applied-cfg") == 0) applied_file = argval(argc, argv, &i);
		else if (strcmp(a, "-cfg") == 0) bootstrap_file = argval(argc, argv, &i);
		else if (strcmp(a, "-broadcast") == 0) broadcast = 1;
		else if (strcmp(a, "-apply") == 0) g_do_apply = 1;
		else if (strcmp(a, "-daemon") == 0) daemon_mode = 1;
		else if (strcmp(a, "-n") == 0) iterations = atoi(argval(argc, argv, &i));
		else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			printf("usage: ax10 [-url U] [-key HEX | -key-file F] [-mac-iface I] [-ip A]\n"
			       "            [-broadcast] [-apply] [-cfg F] [-applied-cfg F] [-dump F] [-save-authkey F]\n"
			       "            [-every SEC] [-daemon] [-n N] [-model M] [-version V] [-hostname H]\n"
			       "subcommands: selftest | plan <cfg> | hostapd <cfg> <wlN>\n");
			return 0;
		}
		else die("unknown arg: %s", a);
	}

	if (daemon_mode) { pid_t p = fork(); if (p < 0) die("fork: %s", strerror(errno)); if (p > 0) return 0; setsid(); }

	unsigned char key[16]; default_key(key);
	char khbuf[64];
	if (keyfile) { char *k = read_whole(keyfile); snprintf(khbuf, sizeof khbuf, "%s", k); free(k); keyhex = khbuf; }
	int adopted = 0, gcm = 0;
	if (keyhex && *keyhex) {
		char kh[64]; int j = 0; for (int i = 0; keyhex[i] && j < 63; i++) if (keyhex[i] != '\n' && keyhex[i] != '\r' && keyhex[i] != ' ') kh[j++] = keyhex[i]; kh[j] = 0;
		if (hex2key(kh, key) != 0) die("bad -key hex");
		adopted = 1; gcm = 1;  /* a stored key means already adopted; this controller speaks GCM */
	}

	if (applied_file) {
		char *k = read_whole(applied_file);
		if (*k) { g_applied_cfg = strdup(k); logmsg("seeded applied-cfg from %s (%zu bytes)", applied_file, strlen(k)); }
		free(k);
	}
	/* -cfg: apply a stored config at boot before the controller answers, so
	 * Wi-Fi is up immediately and offline-capable; the inform loop then syncs. */
	if (bootstrap_file && g_do_apply) {
		char *k = read_whole(bootstrap_file);
		if (*k && (!g_applied_cfg || strcmp(k, g_applied_cfg) != 0)) {
			Plan pl; Cfg sc; cfg_parse(k, &sc); compute(&sc, &pl);
			logmsg("bootstrap: applying stored config from %s (%d VAPs)", bootstrap_file, pl.nvap);
			apply_plan(&pl);
			free(g_applied_cfg); g_applied_cfg = strdup(k);
			for (int i = 0; i < sc.n; i++) { free(sc.p[i].k); free(sc.p[i].v); } free(sc.p);
		}
		free(k);
	}

	unsigned char mac[6]; char macstr[18];
	if (read_mac(mac_iface, mac, macstr) != 0) die("cannot read MAC of %s", mac_iface);
	logmsg("device MAC %s from %s", macstr, mac_iface);
	uint32_t ip = ipopt ? inet_addr(ipopt) : iface_ipv4(mac_iface);
	char ipstr[16]; struct in_addr ia; ia.s_addr = ip; snprintf(ipstr, sizeof ipstr, "%s", inet_ntoa(ia));

	if (broadcast) { disc_open(ip); logmsg("UBNT discovery broadcasting from %s (mac %s model %s)", ipstr, macstr, model); }

	time_t start = time(NULL);
	for (int i = 0; iterations == 0 || i < iterations; i++) {
		uint32_t uptime = (uint32_t)(time(NULL) - start);
		if (broadcast) { disc_send(mac, ip, host, model, version, uptime, (uint32_t)(i + 1), adopt_port); logmsg("broadcast #%d sent (seq %d, ip %s)", i, i + 1, ipstr); }
		char *payload = build_payload(macstr, ip, host, model, version, url, uptime, g_cfgversion, adopted);
		unsigned char *frame; long fl = inform_encode(mac, (const unsigned char *)payload, strlen(payload), key, gcm, &frame);
		free(payload);
		if (fl < 0) { logmsg("inform #%d encode failed", i); }
		else {
			unsigned char *resp = NULL; size_t rlen = 0;
			int st = http_post(url, frame, fl, &resp, &rlen);
			free(frame);
			if (st < 0) logmsg("inform #%d post error", i);
			else if (st == 404) logmsg("inform #%d -> 404 (pending; normal)", i);
			else if (st == 200 && rlen >= 40) {
				unsigned char *pt; long pl = inform_decode(resp, rlen, key, &pt);
				if (pl < 0) logmsg("inform #%d -> 200 but decode failed", i);
				else { char *js = xmalloc(pl + 1); memcpy(js, pt, pl); js[pl] = 0; handle_reply(js, key, &gcm, &adopted); free(js); free(pt); }
			} else logmsg("inform #%d -> HTTP %d (%zu bytes)", i, st, rlen);
			free(resp);
		}
		if (iterations == 0 || i < iterations - 1) sleep(every);
	}
	return 0;
}
