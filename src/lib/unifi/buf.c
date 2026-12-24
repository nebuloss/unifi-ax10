#include "unifi/buf.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

static void grow(unifi_buf *b, size_t need)
{
	if (b->len + need <= b->cap)
		return;
	size_t cap = (b->len + need) * 2 + 64;
	unsigned char *p = realloc(b->data, cap);
	if (!p)
		abort();  /* OOM: unrecoverable for this agent */
	b->data = p;
	b->cap = cap;
}

void unifi_buf_init(unifi_buf *b)
{
	b->data = NULL;
	b->len = b->cap = 0;
}

void unifi_buf_append(unifi_buf *b, const void *p, size_t n)
{
	if (!n)
		return;
	grow(b, n);
	memcpy(b->data + b->len, p, n);
	b->len += n;
}

void unifi_buf_putc(unifi_buf *b, char c)
{
	unifi_buf_append(b, &c, 1);
}

void unifi_buf_puts(unifi_buf *b, const char *s)
{
	unifi_buf_append(b, s, strlen(s));
}

void unifi_buf_printf(unifi_buf *b, const char *fmt, ...)
{
	va_list ap, ap2;
	va_start(ap, fmt);
	va_copy(ap2, ap);
	int n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (n < 0) {
		va_end(ap2);
		return;
	}
	grow(b, (size_t)n + 1);
	vsnprintf((char *)b->data + b->len, (size_t)n + 1, fmt, ap2);
	va_end(ap2);
	b->len += (size_t)n;
}

char *unifi_buf_steal(unifi_buf *b)
{
	unifi_buf_putc(b, 0);  /* NUL-terminate */
	char *r = (char *)b->data;
	b->data = NULL;
	b->len = b->cap = 0;
	return r;
}

void unifi_buf_free(unifi_buf *b)
{
	free(b->data);
	b->data = NULL;
	b->len = b->cap = 0;
}
