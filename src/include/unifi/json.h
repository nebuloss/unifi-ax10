/* unifi/json.h - minimal read-only JSON field extraction. */
#ifndef UNIFI_JSON_H
#define UNIFI_JSON_H

/* Extract the (unescaped) string value of a top-level object key.
 * Returns a malloc'd string the caller frees, or NULL if absent. */
char *unifi_json_string(const char *json, const char *key);

#endif /* UNIFI_JSON_H */
