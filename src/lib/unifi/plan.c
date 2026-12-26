#include "unifi/plan.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* --- helpers --------------------------------------------------------------- */

static const char *band_of(const char *mode)
{
	if (!mode)
		return "";
	char m[32];
	int i = 0;
	for (; mode[i] && i < 31; i++)
		m[i] = (mode[i] >= 'A' && mode[i] <= 'Z') ? (char)(mode[i] + 32) : mode[i];
	m[i] = 0;
	if (strstr(m, "ng") || strncmp(m, "11b", 3) == 0 || strncmp(m, "11g", 3) == 0)
		return "2g";
	if (strstr(m, "na") || strstr(m, "ac") || strstr(m, "ax") ||
	    strstr(m, "he") || strstr(m, "eht"))
		return "5g";
	return "";
}

static const char *radio_of(const char *band)
{
	if (strcmp(band, "2g") == 0)
		return "wl1";
	if (strcmp(band, "5g") == 0)
		return "wl0";
	return "";
}

static int vid_of_bridge(const char *name)
{
	if (!name)
		return 0;
	const char *dot = strchr(name, '.');
	return dot ? atoi(dot + 1) : 0;
}

static const char *security_of(const unifi_cfg *c, const char *a)
{
	const char *wpa = unifi_cfg_getf(c, "%swpa", a);
	if (!wpa || !*wpa || strcmp(wpa, "0") == 0)
		return "open";
	const char *mgmt = unifi_cfg_getf(c, "%swpa.key.1.mgmt", a);
	char m[32] = "";
	if (mgmt) {
		int i = 0;
		for (; mgmt[i] && i < 31; i++)
			m[i] = (mgmt[i] >= 'a' && mgmt[i] <= 'z') ? (char)(mgmt[i] - 32) : mgmt[i];
		m[i] = 0;
	}
	if (strstr(m, "SAE") && strcmp(wpa, "3") == 0)
		return "wpa3-sae";
	if (strstr(m, "SAE"))
		return "wpa2/wpa3-sae";
	if (strcmp(wpa, "2") == 0)
		return "wpa2-psk";
	if (strcmp(wpa, "1") == 0)
		return "wpa-psk";
	return "wpa?";
}

/* --- compute --------------------------------------------------------------- */

void unifi_plan_compute(const unifi_cfg *c, unifi_plan *pl)
{
	memset(pl, 0, sizeof *pl);

	/* 1. VLAN uplink subifs */
	int idx[16];
	int n = unifi_cfg_indices(c, "vlan", idx, 16);
	for (int i = 0; i < n && pl->nsubif < UNIFI_MAX_SUBIF; i++) {
		const char *dev = unifi_cfg_getf(c, "vlan.%d.devname", idx[i]);
		const char *ids = unifi_cfg_getf(c, "vlan.%d.id", idx[i]);
		int vid = ids ? atoi(ids) : 0;
		if (!dev || !*dev || vid == 0)
			continue;
		unifi_subif *s = &pl->subifs[pl->nsubif++];
		snprintf(s->parent, sizeof s->parent, "%s", dev);
		s->vid = vid;
		snprintf(s->name, sizeof s->name, "%s.%d", dev, vid);
	}

	/* 2. radios + VAP-devname -> phy map */
	struct { char phy[24], band[4], channel[8], country[8]; } radios[8];
	int nr = 0;
	struct { char dev[40], phy[24]; } v2p[32];
	int nv2p = 0;
	int ridx[16];
	int nri = unifi_cfg_indices(c, "radio", ridx, 16);
	for (int i = 0; i < nri; i++) {
		const char *phy = unifi_cfg_getf(c, "radio.%d.phyname", ridx[i]);
		if (!phy || !*phy)
			continue;
		const char *cc = unifi_cfg_getf(c, "radio.%d.countrycode", ridx[i]);
		if (!cc || !*cc)
			cc = unifi_cfg_get(c, "radio.countrycode");
		if (nr < 8) {
			snprintf(radios[nr].phy, sizeof radios[nr].phy, "%s", phy);
			snprintf(radios[nr].band, sizeof radios[nr].band, "%s",
			         band_of(unifi_cfg_getf(c, "radio.%d.ieee_mode", ridx[i])));
			const char *ch = unifi_cfg_getf(c, "radio.%d.channel", ridx[i]);
			snprintf(radios[nr].channel, sizeof radios[nr].channel, "%s", ch ? ch : "");
			snprintf(radios[nr].country, sizeof radios[nr].country, "%s", cc ? cc : "");
			nr++;
		}
		const char *d = unifi_cfg_getf(c, "radio.%d.devname", ridx[i]);
		if (d && *d && nv2p < 32) {
			snprintf(v2p[nv2p].dev, 40, "%s", d);
			snprintf(v2p[nv2p].phy, 24, "%s", phy);
			nv2p++;
		}
		char vpfx[48];
		snprintf(vpfx, sizeof vpfx, "radio.%d.virtual", ridx[i]);
		int vv[16];
		int nvv = unifi_cfg_indices(c, vpfx, vv, 16);
		for (int k = 0; k < nvv; k++) {
			const char *vd = unifi_cfg_getf(c, "radio.%d.virtual.%d.devname",
			                                ridx[i], vv[k]);
			if (vd && *vd && nv2p < 32) {
				snprintf(v2p[nv2p].dev, 40, "%s", vd);
				snprintf(v2p[nv2p].phy, 24, "%s", phy);
				nv2p++;
			}
		}
	}

	/* 3. bridge port -> vid map */
	struct { char dev[40]; int vid; } pv[48];
	int npv = 0;
	int bidx[16];
	int nb = unifi_cfg_indices(c, "bridge", bidx, 16);
	for (int i = 0; i < nb; i++) {
		const char *name = unifi_cfg_getf(c, "bridge.%d.devname", bidx[i]);
		if (!name || !*name)
			continue;
		int vid = vid_of_bridge(name);
		char ppfx[48];
		snprintf(ppfx, sizeof ppfx, "bridge.%d.port", bidx[i]);
		int pidx[32];
		int np = unifi_cfg_indices(c, ppfx, pidx, 32);
		for (int k = 0; k < np; k++) {
			const char *d = unifi_cfg_getf(c, "bridge.%d.port.%d.devname",
			                               bidx[i], pidx[k]);
			if (d && *d && npv < 48) {
				snprintf(pv[npv].dev, 40, "%s", d);
				pv[npv].vid = vid;
				npv++;
			}
		}
	}

	/* 4. aaa VAPs */
	int aidx[16];
	int na = unifi_cfg_indices(c, "aaa", aidx, 16);
	for (int i = 0; i < na && pl->nvap < UNIFI_MAX_VAP; i++) {
		char a[16];
		snprintf(a, sizeof a, "aaa.%d.", aidx[i]);
		const char *dev = unifi_cfg_getf(c, "%sdevname", a);
		const char *ssid = unifi_cfg_getf(c, "%sssid", a);
		if (!dev || !*dev || !ssid || !*ssid)
			continue;

		const char *phy = NULL;
		for (int x = 0; x < nv2p; x++)
			if (strcmp(v2p[x].dev, dev) == 0) {
				phy = v2p[x].phy;
				break;
			}
		char phybuf[24];
		if (!phy) {
			const char *ap = strstr(dev, "ap");
			if (ap && ap > dev) {
				size_t l = (size_t)(ap - dev);
				if (l > 23)
					l = 23;
				memcpy(phybuf, dev, l);
				phybuf[l] = 0;
				phy = phybuf;
			} else {
				phy = dev;
			}
		}
		const char *bnd = "";
		int rr = -1;
		for (int x = 0; x < nr; x++)
			if (strcmp(radios[x].phy, phy) == 0) {
				bnd = radios[x].band;
				rr = x;
				break;
			}
		int vid = 0;
		for (int x = 0; x < npv; x++)
			if (strcmp(pv[x].dev, dev) == 0) {
				vid = pv[x].vid;
				break;
			}
		int bv = vid_of_bridge(unifi_cfg_getf(c, "%sbr.devname", a));
		if (bv > 0)
			vid = bv;

		unifi_vap *ap = &pl->vaps[pl->nvap++];
		snprintf(ap->devname, sizeof ap->devname, "%s", dev);
		snprintf(ap->phy, sizeof ap->phy, "%s", phy);
		snprintf(ap->band, sizeof ap->band, "%s", bnd);
		snprintf(ap->radio, sizeof ap->radio, "%s", radio_of(bnd));
		snprintf(ap->ssid, sizeof ap->ssid, "%s", ssid);
		snprintf(ap->security, sizeof ap->security, "%s", security_of(c, a));
		ap->vid = vid;
		const char *hide = unifi_cfg_getf(c, "%shide_ssid", a);
		ap->hidden = (hide && strcmp(hide, "true") == 0);
		const char *k = unifi_cfg_getf(c, "%swpa.psk", a);
		if (k && *k) {
			ap->has_psk = 1;
			snprintf(ap->psk, sizeof ap->psk, "%s", k);
		}
		/* roaming + management-frame-protection capabilities */
		const char *bt = unifi_cfg_getf(c, "%sbss_transition", a);
		ap->bss_transition = (bt && strcmp(bt, "enabled") == 0);
		const char *k11 = unifi_cfg_getf(c, "%s11k.status", a);
		ap->rrm = (k11 && strcmp(k11, "enabled") == 0);
		const char *fts = unifi_cfg_getf(c, "%sft.status", a);
		ap->ft = (fts && strcmp(fts, "enabled") == 0);
		const char *pm = unifi_cfg_getf(c, "%spmf.status", a);
		if (pm && strcmp(pm, "required") == 0)
			ap->pmf = 2;
		else if (pm && (strcmp(pm, "optional") == 0 || strcmp(pm, "enabled") == 0))
			ap->pmf = 1;
		else
			ap->pmf = 0;
		if (rr >= 0) {
			snprintf(ap->channel, sizeof ap->channel, "%s", radios[rr].channel);
			snprintf(ap->country, sizeof ap->country, "%s", radios[rr].country);
		}
	}

	/* 5. stable sort VAPs by devname */
	for (int a = 0; a < pl->nvap; a++)
		for (int b = a + 1; b < pl->nvap; b++)
			if (strcmp(pl->vaps[b].devname, pl->vaps[a].devname) < 0) {
				unifi_vap t = pl->vaps[a];
				pl->vaps[a] = pl->vaps[b];
				pl->vaps[b] = t;
			}

	/* 6. allocate wlN.{1,3} slots per radio + brv<vid> bridge */
	int slots[2] = { 1, 3 };
	struct { char radio[8]; int used; } sl[4];
	int nsl = 0;
	for (int i = 0; i < pl->nvap; i++) {
		unifi_vap *ap = &pl->vaps[i];
		if (!*ap->radio)
			continue;
		int si = -1;
		for (int x = 0; x < nsl; x++)
			if (strcmp(sl[x].radio, ap->radio) == 0) {
				si = x;
				break;
			}
		if (si < 0) {
			si = nsl;
			snprintf(sl[nsl].radio, 8, "%s", ap->radio);
			sl[nsl].used = 0;
			nsl++;
		}
		int nth = sl[si].used++;
		if (nth >= 2) {
			strncat(pl->notes, "radio over 2 VAPs; extra needs new brcm BSS\n",
			        sizeof pl->notes - strlen(pl->notes) - 1);
			continue;
		}
		snprintf(ap->ifname, sizeof ap->ifname, "%s.%d", ap->radio, slots[nth]);
		if (ap->vid > 0)
			snprintf(ap->bridge, sizeof ap->bridge, "brv%d", ap->vid);
		else
			snprintf(ap->bridge, sizeof ap->bridge, "br-lan");
	}

	/* 7. unique VIDs from subifs */
	for (int i = 0; i < pl->nsubif; i++) {
		int dup = 0;
		for (int x = 0; x < pl->nvid; x++)
			if (pl->vids[x] == pl->subifs[i].vid)
				dup = 1;
		if (!dup && pl->nvid < UNIFI_MAX_VID)
			pl->vids[pl->nvid++] = pl->subifs[i].vid;
	}
}

int unifi_plan_managed_radios(const unifi_plan *pl, char out[4][8])
{
	int n = 0;
	for (int i = 0; i < pl->nvap; i++) {
		const unifi_vap *ap = &pl->vaps[i];
		if (!ap->ifname[0] || ap->vid <= 0 || !*ap->radio)
			continue;
		int dup = 0;
		for (int x = 0; x < n; x++)
			if (strcmp(out[x], ap->radio) == 0)
				dup = 1;
		if (!dup && n < 4) {
			snprintf(out[n], 8, "%s", ap->radio);
			n++;
		}
	}
	for (int a = 0; a < n; a++)
		for (int b = a + 1; b < n; b++)
			if (strcmp(out[b], out[a]) < 0) {
				char t[8];
				snprintf(t, 8, "%s", out[a]);
				snprintf(out[a], 8, "%s", out[b]);
				snprintf(out[b], 8, "%s", t);
			}
	return n;
}
