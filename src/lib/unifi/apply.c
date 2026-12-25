#include "unifi/apply.h"
#include "unifi/hostapd.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static void conf_paths(const char *radio, char vendor[64], char ours[64])
{
	snprintf(vendor, 64, "/tmp/%s.1_hapd.conf", radio);
	snprintf(ours, 64, "/tmp/%s_ax10.conf", radio);
}

/* The managed VAPs on a radio, sorted by allocated ifname. */
static int radio_vaps(const unifi_plan *pl, const char *radio, const unifi_vap *aps[8])
{
	int n = 0;
	for (int i = 0; i < pl->nvap; i++)
		if (strcmp(pl->vaps[i].radio, radio) == 0 && pl->vaps[i].ifname[0] &&
		    pl->vaps[i].vid > 0 && n < 8)
			aps[n++] = &pl->vaps[i];
	for (int a = 0; a < n; a++)
		for (int b = a + 1; b < n; b++)
			if (strcmp(aps[b]->ifname, aps[a]->ifname) < 0) {
				const unifi_vap *t = aps[a];
				aps[a] = aps[b];
				aps[b] = t;
			}
	return n;
}

void unifi_apply(unifi_platform *p, const unifi_plan *pl)
{
	/* 1. VLAN uplink subifs */
	for (int i = 0; i < pl->nsubif; i++) {
		unifi_platform_run(p, "ip link add link %s name %s type vlan id %d 2>/dev/null; true",
		                   pl->subifs[i].parent, pl->subifs[i].name, pl->subifs[i].vid);
		unifi_platform_run(p, "ip link set %s up", pl->subifs[i].name);
	}

	/* 2. a bridge per VLAN, with its uplink subif enslaved */
	for (int i = 0; i < pl->nvid; i++) {
		int vid = pl->vids[i];
		const char *sub = NULL;
		for (int x = 0; x < pl->nsubif; x++)
			if (pl->subifs[x].vid == vid) {
				sub = pl->subifs[x].name;
				break;
			}
		unifi_platform_run(p, "brctl addbr brv%d 2>/dev/null; true", vid);
		if (sub)
			unifi_platform_run(p, "brctl addif brv%d %s 2>/dev/null; true", vid, sub);
		unifi_platform_run(p, "ifconfig brv%d up", vid);
	}

	/* 3. one hostapd per radio (primary VAP + bss= children) */
	char radios[4][8];
	int nr = unifi_plan_managed_radios(pl, radios);
	for (int r = 0; r < nr; r++) {
		char *conf = unifi_hostapd_conf(pl, radios[r]);
		if (!conf)
			continue;
		char vendor[64], ours[64];
		conf_paths(radios[r], vendor, ours);
		unifi_platform_run(p, "kill $(ps w | grep '[h]ostapd -B %s' | awk '{print $1}') 2>/dev/null; true",
		                   vendor);
		const unifi_vap *aps[8];
		int n = radio_vaps(pl, radios[r], aps);
		/* Make sure every extra bss= child vif actually exists before hostapd
		 * binds to it. On brcm these are dynamic vifs owned by whichever hostapd
		 * is up; a boot race (we take over before the radio finished creating
		 * them) or a prior revert can leave one absent, after which 'wl ... bss
		 * up' fails with "adapter not found" and the BSS is lost for good -- the
		 * stuck "2 vaps" on 2.4GHz (wl1.3 / the 2.4GHz user SSID). 'wlconf <if>
		 * up' instantiates and configures the vif from nvram (the vendor's own
		 * primitive) and is a no-op when it already exists, so it self-heals
		 * both the boot race and the re-apply teardown. */
		for (int i = 1; i < n; i++)
			unifi_platform_run(p, "for t in 1 2 3; do wlconf %s up 2>/dev/null && break; sleep 1; done; true",
			                   aps[i]->ifname);
		unifi_platform_write_file(p, ours, conf, strlen(conf), 0600);
		free(conf);
		unifi_platform_run(p, "hostapd -B %s", ours);
		/* Children still come up 'down' on brcm; nudge them up (fails right
		 * after hostapd launch, so retry). */
		for (int i = 1; i < n; i++)
			unifi_platform_run(p, "for t in 1 2 3 4 5 6; do wl -i %s bss up 2>/dev/null && break; sleep 1; done; true",
			                   aps[i]->ifname);
	}
}

void unifi_revert(unifi_platform *p, const unifi_plan *pl)
{
	char radios[4][8];
	int nr = unifi_plan_managed_radios(pl, radios);
	for (int r = 0; r < nr; r++) {
		char vendor[64], ours[64];
		conf_paths(radios[r], vendor, ours);
		unifi_platform_run(p, "kill $(ps w | grep '[h]ostapd -B %s' | awk '{print $1}') 2>/dev/null; true",
		                   ours);
		unifi_platform_run(p, "hostapd -B %s 2>/dev/null; true", vendor);
		const unifi_vap *aps[8];
		int n = radio_vaps(pl, radios[r], aps);
		for (int i = 1; i < n; i++)
			unifi_platform_run(p, "wl -i %s bss down 2>/dev/null; true", aps[i]->ifname);
	}
	for (int i = 0; i < pl->nvid; i++) {
		unifi_platform_run(p, "ifconfig brv%d down 2>/dev/null; true", pl->vids[i]);
		unifi_platform_run(p, "brctl delbr brv%d 2>/dev/null; true", pl->vids[i]);
	}
	for (int i = 0; i < pl->nsubif; i++)
		unifi_platform_run(p, "ip link del %s 2>/dev/null; true", pl->subifs[i].name);
}
