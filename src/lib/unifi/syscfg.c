#include "unifi/syscfg.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

static char *trimdup(const char *s, size_t n)
{
	while (n && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) {
		s++;
		n--;
	}
	while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
	             s[n - 1] == '\r' || s[n - 1] == '\n'))
		n--;
	char *r = malloc(n + 1);
	if (!r)
		abort();
	memcpy(r, s, n);
	r[n] = 0;
	return r;
}

void unifi_cfg_parse(const char *text, unifi_cfg *cfg)
{
	cfg->pairs = NULL;
	cfg->count = 0;
	cfg->cap = 0;
	if (!text)
		return;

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
				if (cfg->count >= cfg->cap) {
					cfg->cap = cfg->cap * 2 + 32;
					cfg->pairs = realloc(cfg->pairs,
					                     (size_t)cfg->cap * sizeof(unifi_cfg_pair));
					if (!cfg->pairs)
						abort();
				}
				cfg->pairs[cfg->count].key = k;
				cfg->pairs[cfg->count].val = v;
				cfg->count++;
			}
		}
		free(line);
		if (!nl)
			break;
		s = nl + 1;
	}
}

void unifi_cfg_free(unifi_cfg *cfg)
{
	for (int i = 0; i < cfg->count; i++) {
		free(cfg->pairs[i].key);
		free(cfg->pairs[i].val);
	}
	free(cfg->pairs);
	cfg->pairs = NULL;
	cfg->count = cfg->cap = 0;
}

const char *unifi_cfg_get(const unifi_cfg *cfg, const char *key)
{
	for (int i = 0; i < cfg->count; i++)
		if (strcmp(cfg->pairs[i].key, key) == 0)
			return cfg->pairs[i].val;
	return NULL;
}

const char *unifi_cfg_getf(const unifi_cfg *cfg, const char *fmt, ...)
{
	char k[256];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(k, sizeof k, fmt, ap);
	va_end(ap);
	return unifi_cfg_get(cfg, k);
}

int unifi_cfg_indices(const unifi_cfg *cfg, const char *prefix, int *out, int max)
{
	int n = 0;
	size_t tl = strlen(prefix);
	for (int i = 0; i < cfg->count; i++) {
		const char *key = cfg->pairs[i].key;
		if (strncmp(key, prefix, tl) != 0 || key[tl] != '.')
			continue;
		const char *rest = key + tl + 1;
		char num[16];
		int j = 0;
		while (rest[j] && rest[j] != '.' && j < 15) {
			num[j] = rest[j];
			j++;
		}
		num[j] = 0;
		if (j == 0)
			continue;
		int ok = 1;
		for (int x = 0; x < j; x++)
			if (num[x] < '0' || num[x] > '9') {
				ok = 0;
				break;
			}
		if (!ok)
			continue;
		int val = atoi(num), dup = 0;
		for (int x = 0; x < n; x++)
			if (out[x] == val) {
				dup = 1;
				break;
			}
		if (!dup && n < max)
			out[n++] = val;
	}
	for (int a = 0; a < n; a++)
		for (int b = a + 1; b < n; b++)
			if (out[b] < out[a]) {
				int t = out[a];
				out[a] = out[b];
				out[b] = t;
			}
	return n;
}
