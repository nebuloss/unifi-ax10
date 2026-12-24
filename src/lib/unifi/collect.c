#define _GNU_SOURCE
#include "unifi/collect.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

static int is_mac(const char *s)
{
	if (strlen(s) < 17)
		return 0;
	for (int i = 0; i < 17; i++) {
		if ((i % 3) == 2) {
			if (s[i] != ':')
				return 0;
		} else if (!isxdigit((unsigned char)s[i])) {
			return 0;
		}
	}
	return 1;
}

static void upper(char *s)
{
	for (; *s; s++)
		*s = (char)toupper((unsigned char)*s);
}

void unifi_collect_parse_info(const char *ifname, const char *out, unifi_radio_state *r)
{
	memset(r, 0, sizeof *r);
	snprintf(r->ifname, sizeof r->ifname, "%s", ifname);
	if (!out)
		return;
	const char *p;
	if ((p = strstr(out, "ESSID: \"")))
		sscanf(p + 8, "%63[^\"]", r->ssid);
	if ((p = strstr(out, "Access Point: "))) {
		sscanf(p + 14, "%17s", r->bssid);
		upper(r->bssid);
	}
	if ((p = strstr(out, "Channel: "))) {
		double ghz = 0;
		sscanf(p + 9, "%d (%lf", &r->channel, &ghz);
		r->freq_mhz = (int)(ghz * 1000 + 0.5);
	}
	if ((p = strstr(out, "Tx-Power: ")))
		sscanf(p + 10, "%d", &r->tx_power);
	if ((p = strstr(out, "Mode: ")))
		sscanf(p + 6, "%15s", r->mode);
	if ((p = strstr(out, "Type: ")))
		sscanf(p + 6, "%15s", r->driver);
	if ((p = strstr(out, "Encryption: "))) {
		sscanf(p + 12, "%31[^\n]", r->encryption);
		size_t n = strlen(r->encryption);
		while (n && (r->encryption[n - 1] == ' ' || r->encryption[n - 1] == '\r'))
			r->encryption[--n] = 0;
	}
}

int unifi_collect_parse_assoclist(const char *out, unifi_station **stations)
{
	*stations = NULL;
	if (!out)
		return 0;
	char *copy = strdup(out);
	if (!copy)
		return 0;

	unifi_station *arr = NULL;
	int cap = 0, n = 0;
	unifi_station *cur = NULL;

	char *save = NULL;
	for (char *ln = strtok_r(copy, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
		char mac[32];
		int sig, noi;
		if (sscanf(ln, "%31s %d dBm / %d dBm", mac, &sig, &noi) == 3 && is_mac(mac)) {
			if (n >= cap) {
				cap = cap * 2 + 8;
				arr = realloc(arr, (size_t)cap * sizeof *arr);
				if (!arr)
					abort();
			}
			cur = &arr[n++];
			memset(cur, 0, sizeof *cur);
			snprintf(cur->mac, sizeof cur->mac, "%s", mac);
			upper(cur->mac);
			cur->signal = sig;
			cur->noise = noi;
			const char *a = strstr(ln, "ms ago");
			if (a) {
				const char *q = a;
				while (q > ln && q[-1] == ' ')
					q--;
				const char *e = q;
				while (q > ln && isdigit((unsigned char)q[-1]))
					q--;
				if (e > q)
					cur->inact_ms = atoi(q);
			}
			continue;
		}
		if (!cur)
			continue;
		const char *p;
		if ((p = strstr(ln, "RX: ")))
			cur->rx_rate = atof(p + 4);
		else if ((p = strstr(ln, "TX: ")))
			cur->tx_rate = atof(p + 4);
	}
	free(copy);
	*stations = arr;
	return n;
}

int unifi_collect_radio(unifi_platform *p, const char *ifname, unifi_radio_state *r)
{
	memset(r, 0, sizeof *r);
	snprintf(r->ifname, sizeof r->ifname, "%s", ifname);
	if (!p || !p->run_capture)
		return -1;

	char cmd[128];
	snprintf(cmd, sizeof cmd, "iwinfo %s info 2>/dev/null", ifname);
	char *info = p->run_capture(p, cmd);
	if (info) {
		if (!strstr(info, "No such wireless device"))
			unifi_collect_parse_info(ifname, info, r);
		free(info);
	}

	snprintf(cmd, sizeof cmd, "iwinfo %s assoclist 2>/dev/null", ifname);
	char *al = p->run_capture(p, cmd);
	if (al) {
		r->nsta = unifi_collect_parse_assoclist(al, &r->stations);
		free(al);
	}
	return 0;
}

void unifi_radio_state_free(unifi_radio_state *r)
{
	if (!r)
		return;
	free(r->stations);
	r->stations = NULL;
	r->nsta = 0;
}
