#include "unifi/platform.h"

#include <stdio.h>
#include <stdarg.h>

int unifi_platform_run(unifi_platform *p, const char *fmt, ...)
{
	if (!p || !p->run)
		return -1;
	char cmd[1024];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(cmd, sizeof cmd, fmt, ap);
	va_end(ap);
	return p->run(p, cmd);
}

int unifi_platform_write_file(unifi_platform *p, const char *path,
                              const void *data, size_t n, int mode)
{
	if (!p || !p->write_file)
		return -1;
	return p->write_file(p, path, data, n, mode);
}
