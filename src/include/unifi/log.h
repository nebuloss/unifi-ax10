/* unifi/log.h - timestamped leveled logging. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	UNIFI_LOG_ERROR = 0,
	UNIFI_LOG_WARN  = 1,
	UNIFI_LOG_INFO  = 2,
	UNIFI_LOG_DEBUG = 3
} unifi_log_level;

void unifi_log_set_level(unifi_log_level lvl);
void unifi_log(unifi_log_level lvl, const char *fmt, ...);

#define unifi_error(...) unifi_log(UNIFI_LOG_ERROR, __VA_ARGS__)
#define unifi_warn(...)  unifi_log(UNIFI_LOG_WARN,  __VA_ARGS__)
#define unifi_info(...)  unifi_log(UNIFI_LOG_INFO,  __VA_ARGS__)
#define unifi_debug(...) unifi_log(UNIFI_LOG_DEBUG, __VA_ARGS__)

#ifdef __cplusplus
}
#endif
