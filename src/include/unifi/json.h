/* unifi/json.h - minimal read-only JSON field extraction. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Extract the (unescaped) string value of a top-level object key.
 * Returns a malloc'd string the caller frees, or NULL if absent. */
char *unifi_json_string(const char *json, const char *key);

#ifdef __cplusplus
}
#endif
