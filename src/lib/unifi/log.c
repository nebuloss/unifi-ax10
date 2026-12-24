#include "unifi/log.h"

#include <stdio.h>
#include <stdarg.h>
#include <time.h>

static unifi_log_level g_level = UNIFI_LOG_INFO;

void unifi_log_set_level(unifi_log_level lvl)
{
	g_level = lvl;
}

void unifi_log(unifi_log_level lvl, const char *fmt, ...)
{
	if (lvl > g_level)
		return;

	char ts[32];
	time_t now = time(NULL);
	struct tm tm;
	localtime_r(&now, &tm);
	strftime(ts, sizeof ts, "%Y/%m/%d %H:%M:%S", &tm);

	FILE *out = (lvl <= UNIFI_LOG_WARN) ? stderr : stdout;
	fputs(ts, out);
	fputc(' ', out);

	va_list ap;
	va_start(ap, fmt);
	vfprintf(out, fmt, ap);
	va_end(ap);

	fputc('\n', out);
	fflush(out);
}
