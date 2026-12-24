/* unifi/buf.h - growable byte buffer. */
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	unsigned char *data;
	size_t         len;
	size_t         cap;
} unifi_buf;

void  unifi_buf_init(unifi_buf *b);
void  unifi_buf_append(unifi_buf *b, const void *p, size_t n);
void  unifi_buf_putc(unifi_buf *b, char c);
void  unifi_buf_puts(unifi_buf *b, const char *s);
void  unifi_buf_printf(unifi_buf *b, const char *fmt, ...);
/* NUL-terminate, hand ownership of the (malloc'd) bytes to the caller, reset. */
char *unifi_buf_steal(unifi_buf *b);
void  unifi_buf_free(unifi_buf *b);

#ifdef __cplusplus
}
#endif
