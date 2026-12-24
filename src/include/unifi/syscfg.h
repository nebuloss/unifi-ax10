/* unifi/syscfg.h - the UniFi key=value system_cfg / mgmt_cfg map. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	char *key;
	char *val;
} unifi_cfg_pair;

typedef struct {
	unifi_cfg_pair *pairs;
	int             count;
	int             cap;
} unifi_cfg;

void        unifi_cfg_parse(const char *text, unifi_cfg *cfg);
void        unifi_cfg_free(unifi_cfg *cfg);
const char *unifi_cfg_get(const unifi_cfg *cfg, const char *key);
const char *unifi_cfg_getf(const unifi_cfg *cfg, const char *fmt, ...);
/* Sorted, unique numeric sub-indices directly under "prefix." into out[];
 * returns the count (<= max). E.g. prefix "radio" over radio.0.*, radio.1.*. */
int         unifi_cfg_indices(const unifi_cfg *cfg, const char *prefix, int *out, int max);

#ifdef __cplusplus
}
#endif
